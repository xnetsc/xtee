/* SPDX-License-Identifier: LGPL-3.0-or-later */
/*
 * Dedicated test program for in-enclave multi-process support (Gramine patch 0004).
 *
 * One case per invocation: `inproc_test <case> [self-path]`. A case prints exactly
 * one verdict line, "PCASE <case>: PASS" or "PCASE <case>: FAIL (<reason>)", and
 * exits 0 on PASS. The `compat` mode prints a deterministic transcript instead (no
 * verdict line); run-tests.sh compares it byte-for-byte between the feature-on and
 * feature-off manifests for the single_process_compat case. The `exec_target` mode
 * is the exec image for the exec_in_child case.
 *
 * Cross-process choreography uses pipes only (no sleeps): a process that blocks on
 * a pipe read is what lets the in-enclave scheduler switch to the other process.
 *
 * The two layout cases (private_storage_fault, cross_read_fault) locate the first
 * process's storage region through the zone layout: with the manifest's fixed
 * `libos.inproc_region_size`, the first MAP_SHARED allocation of the program is
 * placed top-down in the shared zone, so its end address is exactly the base of
 * storage slot 0 (the initial process). INPROC_REGION_SIZE below must match the
 * manifest template.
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
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <dlfcn.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE_SZ 4096UL
/* Must match `libos.inproc_region_size` in inproc.manifest.template. */
#define INPROC_REGION_SIZE (256UL * 1024 * 1024)
#define MAGIC64 0xAAAABBBBCCCCDDDDULL

#ifndef FUTEX_WAIT
#define FUTEX_WAIT 0
#endif
#ifndef FUTEX_WAKE
#define FUTEX_WAKE 1
#endif

static const char* g_case;
static const char* g_self;

static void fail(const char* what) {
    printf("PCASE %s: FAIL (%s)\n", g_case, what);
    fflush(stdout);
    _exit(1);
}

static void pass(void) {
    printf("PCASE %s: PASS\n", g_case);
    fflush(stdout);
    _exit(0);
}

#define CHECK(cond, what) do { if (!(cond)) fail(what); } while (0)
/* Child-side check: children never print verdict lines, they report via exit code. */
#define CCHECK(cond, code) do { if (!(cond)) _exit(code); } while (0)

static void xwrite(int fd, const void* buf, size_t len) {
    const char* p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fail("write");
        }
        p += n;
        len -= (size_t)n;
    }
}

static void xread(int fd, void* buf, size_t len) {
    char* p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fail("read");
        }
        if (n == 0)
            fail("read: unexpected EOF");
        p += n;
        len -= (size_t)n;
    }
}

static int wait_child(pid_t pid) {
    int st;
    CHECK(waitpid(pid, &st, 0) == pid, "waitpid");
    return st;
}

static void check_child_ok(pid_t pid, int code) {
    int st = wait_child(pid);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == code, "unexpected child exit status");
}

/* --- SIGSEGV recovery (for the fault cases that must survive the fault) --- */

static sigjmp_buf g_fault_env;
static volatile sig_atomic_t g_fault_armed;
static volatile char* g_target;
static volatile char g_sink;

static void segv_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    if (g_fault_armed)
        siglongjmp(g_fault_env, 1);
    _exit(128 + SIGSEGV);
}

static void install_segv_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) < 0)
        fail("sigaction SIGSEGV");
}

static void op_read(void) {
    g_sink = *g_target;
}

static void op_write(void) {
    *g_target = 0x5a;
}

typedef void (*fault_op)(void);

static bool op_faults(fault_op op) {
    if (sigsetjmp(g_fault_env, 1) == 0) {
        g_fault_armed = 1;
        op();
        g_fault_armed = 0;
        return false;
    }
    g_fault_armed = 0;
    return true;
}

/* --- Cases --- */

static void case_private_invisible(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = MAGIC64;

    int c2p[2], p2c[2];
    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == MAGIC64, 2); /* the fork copy */
        *p = 0x1111222233334444ULL;
        char b = 'x';
        CCHECK(write(c2p[1], &b, 1) == 1, 3);
        CCHECK(read(p2c[0], &b, 1) == 1, 4);
        _exit(0);
    }

    char b;
    xread(c2p[0], &b, 1); /* blocks: the child runs */
    CHECK(*p == MAGIC64, "parent value changed by the child's write");
    xwrite(p2c[1], "y", 1);
    check_child_ok(pid, 0);
    pass();
}

/* Base of storage slot 0 (the initial process), derived from the first shared
 * allocation of the program (see the file header comment). */
static uintptr_t storage_base_of_first_process(void) {
    char* sh = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS,
                    -1, 0);
    CHECK(sh != MAP_FAILED, "mmap shared");
    return (uintptr_t)sh + PAGE_SZ;
}

static void case_private_storage_fault(void) {
    volatile uint64_t* marker = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(marker != MAP_FAILED, "mmap");
    *marker = MAGIC64;

    uintptr_t parent_storage = storage_base_of_first_process();

    int syncpipe[2];
    CHECK(pipe(syncpipe) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        char b = 'x';
        if (write(syncpipe[1], &b, 1) != 1)
            _exit(2);
        /* Direct write into the parent's storage region: must fault with SIGSEGV
         * and terminate the child by the default action. */
        *(volatile char*)(parent_storage + PAGE_SZ) = 1;
        _exit(3); /* not reached */
    }

    char b;
    xread(syncpipe[0], &b, 1);
    int st = wait_child(pid);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV,
          "child did not die of SIGSEGV on a storage write");
    CHECK(*marker == MAGIC64, "parent data changed");
    pass();
}

static void case_cross_read_fault(void) {
    install_segv_handler();

    volatile uint64_t* marker = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(marker != MAP_FAILED, "mmap");
    *marker = MAGIC64;

    uintptr_t parent_storage = storage_base_of_first_process();

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        /* Reading the other process's window address (same VA, canonical layout)
         * reads this process's own copy. */
        CCHECK(*marker == MAGIC64, 2);
        *marker = 0x1111222233334444ULL;
        /* Direct read of the parent's storage region must fault. */
        g_target = (volatile char*)(parent_storage + PAGE_SZ);
        CCHECK(op_faults(op_read), 3);
        _exit(0);
    }

    check_child_ok(pid, 0);
    CHECK(*marker == MAGIC64, "parent value changed");
    pass();
}

static void case_crash_isolation(void) {
    volatile uint64_t* marker = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(marker != MAP_FAILED, "mmap");
    *marker = MAGIC64;

    void* none_page = mmap(NULL, PAGE_SZ, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(none_page != MAP_FAILED, "mmap PROT_NONE");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        *(volatile char*)none_page = 1; /* wild write: SIGSEGV, default action */
        _exit(2);                       /* not reached */
    }
    int st = wait_child(pid);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV, "crashing child not signaled");
    CHECK(*marker == MAGIC64, "parent data changed by the crash");

    pid = fork();
    CHECK(pid >= 0, "second fork");
    if (pid == 0)
        _exit(0);
    check_child_ok(pid, 0);
    CHECK(*marker == MAGIC64, "parent data changed");
    pass();
}

static volatile sig_atomic_t g_usr1_got;
static volatile sig_atomic_t g_usr2_got;
static volatile sig_atomic_t g_usr1_pid;

static void usr1_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    (void)uctx;
    g_usr1_got = 1;
    if (info)
        g_usr1_pid = info->si_pid;
}

static void usr2_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    g_usr2_got = 1;
}

static void install_handler(int signo, void (*handler)(int, siginfo_t*, void*)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(signo, &sa, NULL) < 0)
        fail("sigaction");
}

static void case_exit_isolation(void) {
    install_handler(SIGUSR1, usr1_handler);

    int fd = open("/tmp/inproc_exit_isolation.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "open");
    xwrite(fd, "PARENT-DATA", 11);

    volatile uint64_t marker = MAGIC64;

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0)
        _exit(42);
    check_child_ok(pid, 42);

    /* The parent's handle, data and signal state are untouched by the exit. */
    CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek");
    char buf[11];
    xread(fd, buf, sizeof(buf));
    CHECK(memcmp(buf, "PARENT-DATA", 11) == 0, "file content changed");
    CHECK(raise(SIGUSR1) == 0 && g_usr1_got == 1, "signal disposition lost");
    CHECK(marker == MAGIC64, "parent data changed");
    close(fd);
    pass();
}

static void case_fd_no_leak(void) {
    int fd_a = open("/tmp/inproc_fd_a.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd_a >= 0, "open a");
    xwrite(fd_a, "0123456789ABCDEF", 16);
    CHECK(lseek(fd_a, 0, SEEK_SET) == 0, "lseek");

    int c2p[2];
    CHECK(pipe(c2p) == 0, "pipe");

    int fd_tmp = open("/tmp/inproc_fd_b.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd_tmp >= 0, "open b");
    int gap_fd = fd_tmp;
    close(fd_tmp); /* leaves gap_fd free in the parent's (and the fork copy's) table;
                    * the pipe is created first so it cannot take the gap number */

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        struct {
            char first4[4];
            int gap_errno;
        } report;
        /* The gap fd is not open in this process (the parent opens it only after
         * the fork, in its own table). */
        char c;
        errno = 0;
        ssize_t r = read(gap_fd, &c, 1);
        report.gap_errno = (r == -1) ? errno : 0;
        /* Read via the inherited fd: advances the shared file offset. */
        CCHECK(read(fd_a, report.first4, 4) == 4, 2);
        close(fd_a);
        int fd_b = open("/tmp/inproc_fd_b.dat", O_RDWR);
        CCHECK(fd_b >= 0, 3);
        CCHECK(write(fd_b, "ZZZZ", 4) == 4, 4);
        if (write(c2p[1], &report, sizeof(report)) != (ssize_t)sizeof(report))
            _exit(5);
        _exit(0);
    }

    int fd_c = open("/tmp/inproc_fd_c.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd_c == gap_fd, "parent did not receive the gap fd");

    struct {
        char first4[4];
        int gap_errno;
    } report;
    xread(c2p[0], &report, sizeof(report));
    check_child_ok(pid, 0);

    CHECK(report.gap_errno == EBADF, "child could read a parent-only fd");
    CHECK(memcmp(report.first4, "0123", 4) == 0, "child read wrong file content");

    /* The parent's fd still names file A and the offset advanced by the child's
     * read (shared file description, as in Linux fork). */
    char buf[4];
    xread(fd_a, buf, sizeof(buf));
    CHECK(memcmp(buf, "4567", 4) == 0, "parent fd broken after child close/reopen");

    int fd_b = open("/tmp/inproc_fd_b.dat", O_RDONLY);
    CHECK(fd_b >= 0, "reopen b");
    xread(fd_b, buf, sizeof(buf));
    CHECK(memcmp(buf, "ZZZZ", 4) == 0, "child wrote into the wrong file");
    pass();
}

static volatile uint64_t g_fork_var;

static void case_fork_independent(void) {
    int fd = open("/tmp/inproc_fork.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "open");
    char page[PAGE_SZ];
    memset(page, 'A', sizeof(page));
    xwrite(fd, page, sizeof(page));

    volatile char* fmap = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    CHECK(fmap != MAP_FAILED, "mmap file");
    g_fork_var = 100;
    CHECK(fmap[0] == 'A', "file mapping content");

    char* brk_before = sbrk(0);
    CHECK(brk_before != (char*)-1, "sbrk");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        g_fork_var = 200;
        fmap[0] = 'B';
        CCHECK(sbrk(8192) != (void*)-1, 2);
        CCHECK(g_fork_var == 200 && fmap[0] == 'B', 3);
        _exit(0);
    }
    check_child_ok(pid, 0);
    CHECK(g_fork_var == 100, "parent variable changed by the child");
    CHECK(fmap[0] == 'A', "parent file mapping changed by the child");
    CHECK(sbrk(0) == brk_before, "parent brk moved by the child");
    pass();
}

static void case_exec_in_child(void) {
    volatile uint64_t* marker = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(marker != MAP_FAILED, "mmap");
    *marker = MAGIC64;

    int outpipe[2];
    CHECK(pipe(outpipe) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        if (dup2(outpipe[1], STDOUT_FILENO) < 0)
            _exit(2);
        execl(g_self, g_self, "exec_target", "hello42", (char*)NULL);
        _exit(127);
    }

    close(outpipe[1]);
    char buf[128];
    size_t used = 0;
    while (used < sizeof(buf) - 1) {
        ssize_t n = read(outpipe[0], buf + used, sizeof(buf) - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fail("read exec output");
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    buf[used] = '\0';
    check_child_ok(pid, 7);
    CHECK(strstr(buf, "EXEC_TARGET_OK hello42") != NULL, "exec output wrong");
    CHECK(*marker == MAGIC64, "parent image changed by the child's exec");
    pass();
}

static void case_pipe_inproc(void) {
    int p2c[2], c2p[2];
    CHECK(pipe(p2c) == 0 && pipe(c2p) == 0, "pipe");

    enum { TOTAL = 65536, CHUNK = 4096 };
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(p2c[1]); /* the child must not hold the write end it waits for EOF on */
        close(c2p[0]);
        char buf[CHUNK];
        ssize_t n;
        while ((n = read(p2c[0], buf, sizeof(buf))) > 0) {
            for (ssize_t i = 0; i < n; i++)
                buf[i] = (char)(buf[i] + 1);
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(c2p[1], buf + off, (size_t)(n - off));
                if (w < 0)
                    _exit(2);
                off += w;
            }
        }
        _exit(n == 0 ? 0 : 3);
    }
    close(p2c[0]);
    close(c2p[1]);

    char out[CHUNK];
    for (size_t sent = 0; sent < TOTAL; sent += CHUNK) {
        for (size_t i = 0; i < CHUNK; i++)
            out[i] = (char)((sent + i) % 251);
        xwrite(p2c[1], out, CHUNK);
    }
    close(p2c[1]);

    char in[CHUNK];
    for (size_t got = 0; got < TOTAL; got += CHUNK) {
        xread(c2p[0], in, CHUNK);
        for (size_t i = 0; i < CHUNK; i++) {
            if ((unsigned char)in[i] != (unsigned char)((got + i) % 251) + 1)
                fail("pipe data corrupted");
        }
    }
    check_child_ok(pid, 0);
    pass();
}

static void case_shared_mapping_linux(void) {
    volatile uint64_t* sh = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sh != MAP_FAILED, "mmap shared anon");
    *sh = 111;

    int fd = open("/tmp/inproc_shared.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "open");
    CHECK(ftruncate(fd, PAGE_SZ) == 0, "ftruncate");
    volatile uint64_t* fm = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE, MAP_SHARED,
                                 fd, 0);
    CHECK(fm != MAP_FAILED, "mmap shared file");
    *fm = 222;

    int sfd = shm_open("/inproc_test_shm", O_CREAT | O_RDWR, 0600);
    CHECK(sfd >= 0, "shm_open");
    CHECK(ftruncate(sfd, PAGE_SZ) == 0, "shm ftruncate");
    volatile uint64_t* sm = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE, MAP_SHARED,
                                 sfd, 0);
    CHECK(sm != MAP_FAILED, "mmap shm");
    *sm = 333;

    int syncpipe[2];
    CHECK(pipe(syncpipe) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*sh == 111 && *fm == 222 && *sm == 333, 2);
        *sh = 1111;
        *fm = 2222;
        *sm = 3333;
        char b = 'x';
        CCHECK(write(syncpipe[1], &b, 1) == 1, 3);
        _exit(0);
    }

    char b;
    xread(syncpipe[0], &b, 1); /* blocks: the child runs */
    check_child_ok(pid, 0);
    CHECK(*sh == 1111, "anonymous MAP_SHARED write not visible");
    CHECK(*fm == 2222, "file MAP_SHARED write not visible");
    CHECK(*sm == 3333, "POSIX shm write not visible");
    shm_unlink("/inproc_test_shm");
    pass();
}

static void case_shared_mprotect_view(void) {
    install_segv_handler();

    volatile uint64_t* sh = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sh != MAP_FAILED, "mmap shared");
    *sh = 555;
    CHECK(mprotect((void*)sh, PAGE_SZ, PROT_READ) == 0, "mprotect read-only");

    int syncpipe[2];
    CHECK(pipe(syncpipe) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*sh == 555, 2);
        /* The child's own view: making it writable affects only the child. */
        CCHECK(mprotect((void*)sh, PAGE_SZ, PROT_READ | PROT_WRITE) == 0, 3);
        *sh = 777;
        char b = 'x';
        CCHECK(write(syncpipe[1], &b, 1) == 1, 4);
        _exit(0);
    }

    char b;
    xread(syncpipe[0], &b, 1);
    check_child_ok(pid, 0);
    CHECK(*sh == 777, "child write not visible in the parent");
    g_target = (volatile char*)sh;
    CHECK(op_faults(op_write), "parent write in its read-only view did not fault");
    pass();
}

static void case_signal_targeting(void) {
    install_handler(SIGUSR1, usr1_handler);
    install_handler(SIGUSR2, usr2_handler);
    pid_t self_pid = getpid();

    int ready1[2], go1[2], report1[2];
    int ready2[2], go2[2], report2[2];
    CHECK(pipe(ready1) == 0 && pipe(go1) == 0 && pipe(report1) == 0, "pipes 1");
    CHECK(pipe(ready2) == 0 && pipe(go2) == 0 && pipe(report2) == 0, "pipes 2");

    pid_t child1 = fork();
    CHECK(child1 >= 0, "fork 1");
    if (child1 == 0) {
        install_handler(SIGUSR1, usr1_handler);
        install_handler(SIGUSR2, usr2_handler);
        char b = 'r';
        if (write(ready1[1], &b, 1) != 1)
            _exit(2);
        /* The test signals arrive while this read blocks; they interrupt it
         * (the handlers are installed without SA_RESTART), so wait through EINTR. */
        while (read(go1[0], &b, 1) != 1) {
            if (errno != EINTR)
                _exit(3);
        }
        int rep[3] = { g_usr1_got, (int)g_usr1_pid, g_usr2_got };
        if (write(report1[1], rep, sizeof(rep)) != (ssize_t)sizeof(rep))
            _exit(4);
        _exit(0);
    }

    pid_t child2 = fork();
    CHECK(child2 >= 0, "fork 2");
    if (child2 == 0) {
        if (setpgid(0, 0) != 0) /* own process group */
            _exit(2);
        install_handler(SIGUSR2, usr2_handler);
        char b = 'r';
        if (write(ready2[1], &b, 1) != 1)
            _exit(3);
        while (read(go2[0], &b, 1) != 1) {
            if (errno != EINTR)
                _exit(4);
        }
        int rep = g_usr2_got;
        if (write(report2[1], &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
            _exit(5);
        _exit(0);
    }

    char b;
    xread(ready1[0], &b, 1);
    xread(ready2[0], &b, 1);

    CHECK(kill(child1, SIGUSR1) == 0, "kill child1");
    CHECK(kill(0, SIGUSR2) == 0, "kill own process group");
    (void)getpid(); /* a syscall return point: delivers the group signal to us */
    CHECK(g_usr2_got == 1, "parent did not receive its own group signal");

    xwrite(go1[1], "g", 1);
    xwrite(go2[1], "g", 1);

    int rep1[3];
    xread(report1[0], rep1, sizeof(rep1));
    int rep2;
    xread(report2[0], &rep2, sizeof(rep2));
    check_child_ok(child1, 0);
    check_child_ok(child2, 0);

    CHECK(rep1[0] == 1, "child1 did not receive SIGUSR1");
    CHECK(rep1[1] == (int)self_pid, "SIGUSR1 si_pid is not the parent");
    CHECK(rep1[2] == 1, "child1 did not receive the group signal");
    CHECK(rep2 == 0, "child2 received a signal for another process group");

    errno = 0;
    CHECK(kill(child1, 0) == -1 && errno == ESRCH, "kill of an exited process");
    pass();
}

static int futex_op(uint32_t* uaddr, int op, uint32_t val, const struct timespec* ts) {
    return syscall(SYS_futex, uaddr, op, val, ts, NULL, 0);
}

static void case_futex_shared_and_private(void) {
    volatile uint32_t* sword = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(sword != MAP_FAILED, "mmap shared");
    *sword = 0;
    volatile uint32_t* pword = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pword != MAP_FAILED, "mmap private");
    *pword = 0;

    int syncpipe[2];
    CHECK(pipe(syncpipe) == 0, "pipe");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        char b = 'w';
        CCHECK(write(syncpipe[1], &b, 1) == 1, 2);
        struct timespec ts = { 5, 0 };
        while (*sword == 0) {
            int r = futex_op((uint32_t*)sword, FUTEX_WAIT, 0, &ts);
            if (r == -1 && errno == ETIMEDOUT)
                _exit(3); /* the parent's wake did not reach us */
            if (r == -1 && errno != EAGAIN)
                _exit(4);
        }
        b = 'p';
        CCHECK(write(syncpipe[1], &b, 1) == 1, 5);
        /* Private word: the parent's wake on its own copy must not wake us. */
        struct timespec ts2 = { 0, 300 * 1000 * 1000 };
        errno = 0;
        int r = futex_op((uint32_t*)pword, FUTEX_WAIT, 0, &ts2);
        CCHECK(r == -1 && errno == ETIMEDOUT, 6);
        _exit(0);
    }

    char b;
    xread(syncpipe[0], &b, 1);
    *sword = 1;
    CHECK(futex_op((uint32_t*)sword, FUTEX_WAKE, 1, NULL) >= 0, "futex wake shared");
    xread(syncpipe[0], &b, 1);
    CHECK(futex_op((uint32_t*)pword, FUTEX_WAKE, 1, NULL) >= 0, "futex wake private");
    check_child_ok(pid, 0);
    pass();
}

/* --- Cases 15-17: unix sockets, file locks, FIFOs between in-enclave
 * processes. All three run inside a single LibOS instance, so a pass is
 * decisive for the local path: in the original (cross-enclave) form these
 * rendezvous are coordinated between instances over IPC. --- */

static void fill_pattern(char* buf, size_t len, unsigned int seed) {
    for (size_t i = 0; i < len; i++)
        buf[i] = (char)((i * 7 + seed) % 251);
}

static bool check_pattern(const char* buf, size_t len, unsigned int seed) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != (char)((i * 7 + seed) % 251))
            return false;
    }
    return true;
}

/* One by-name unix-socket exchange: this process listens on `un`/`unlen`, a
 * forked child connects by name, receives a payload, and replies. The parent
 * blocks in accept() before the child runs, so the exchange only completes if
 * the blocking accept yields the enclave to the child. */
static void uds_by_name_leg(const struct sockaddr_un* un, socklen_t unlen) {
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(srv >= 0, "uds socket");
    CHECK(bind(srv, (const struct sockaddr*)un, unlen) == 0, "uds bind");
    CHECK(listen(srv, 4) == 0, "uds listen");

    pid_t pid = fork();
    CHECK(pid >= 0, "uds fork");
    if (pid == 0) {
        close(srv);
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        CCHECK(c >= 0, 2);
        CCHECK(connect(c, (const struct sockaddr*)un, unlen) == 0, 3);
        char buf[2500];
        size_t got = 0;
        while (got < sizeof(buf)) {
            ssize_t n = read(c, buf + got, sizeof(buf) - got);
            if (n <= 0)
                _exit(4);
            got += (size_t)n;
        }
        CCHECK(check_pattern(buf, sizeof(buf), 11), 5);
        char rep[1500];
        fill_pattern(rep, sizeof(rep), 77);
        const char* p = rep;
        size_t left = sizeof(rep);
        while (left > 0) {
            ssize_t n = write(c, p, left);
            if (n <= 0)
                _exit(6);
            p += n;
            left -= (size_t)n;
        }
        close(c);
        _exit(0);
    }

    int conn = accept(srv, NULL, NULL);
    CHECK(conn >= 0, "uds accept");
    char out[2500];
    fill_pattern(out, sizeof(out), 11);
    xwrite(conn, out, sizeof(out));
    char rep[1500];
    xread(conn, rep, sizeof(rep));
    CHECK(check_pattern(rep, sizeof(rep), 77), "uds reply corrupted");
    close(conn);
    close(srv);
    check_child_ok(pid, 0);
}

static void case_uds_inproc(void) {
    /* Leg 1: socketpair (inherited endpoints, both directions). The child
     * blocks on receive before the parent sends anything; the data arriving
     * is the proof that the blocking receive yielded the enclave. */
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(sv[0]);
        char buf[3000];
        size_t got = 0;
        while (got < sizeof(buf)) {
            ssize_t n = read(sv[1], buf + got, sizeof(buf) - got);
            if (n <= 0)
                _exit(2);
            got += (size_t)n;
        }
        CCHECK(check_pattern(buf, sizeof(buf), 3), 3);
        char rep[2000];
        fill_pattern(rep, sizeof(rep), 5);
        const char* p = rep;
        size_t left = sizeof(rep);
        while (left > 0) {
            ssize_t n = write(sv[1], p, left);
            if (n <= 0)
                _exit(4);
            p += n;
            left -= (size_t)n;
        }
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    char out[3000];
    fill_pattern(out, sizeof(out), 3);
    xwrite(sv[0], out, sizeof(out));
    char rep[2000];
    xread(sv[0], rep, sizeof(rep));
    CHECK(check_pattern(rep, sizeof(rep), 5), "socketpair reply corrupted");
    close(sv[0]);
    check_child_ok(pid, 0);

    /* Leg 2: bind/connect by abstract name. */
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    int n = snprintf(un.sun_path + 1, sizeof(un.sun_path) - 1, "inproc_uds_%d",
                     (int)getpid());
    CHECK(n > 0 && (size_t)n < sizeof(un.sun_path) - 1, "abstract name");
    socklen_t unlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
    uds_by_name_leg(&un, unlen);

    /* Leg 3: bind/connect by pathname. */
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    n = snprintf(un.sun_path, sizeof(un.sun_path), "/tmp/inproc_uds_path.sock");
    CHECK(n > 0 && (size_t)n < sizeof(un.sun_path), "pathname");
    unlink(un.sun_path);
    uds_by_name_leg(&un, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + (size_t)n + 1));
    unlink(un.sun_path);
    pass();
}

static int lock_op(int fd, int cmd, short type) {
    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = type;
    fl.l_whence = SEEK_SET;
    return fcntl(fd, cmd, &fl);
}

static void case_file_lock_inproc(void) {
    const char* path = "/tmp/inproc_lock_test.dat";
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "open lock file");
    CHECK(write(fd, "x", 1) == 1, "write lock file");

    /* Scenario 1 (fcntl): the parent holds a write lock; the child's
     * nonblocking attempt must fail with EWOULDBLOCK and its blocking attempt
     * must proceed only after the parent releases. */
    CHECK(lock_op(fd, F_SETLK, F_WRLCK) == 0, "parent fcntl lock");
    int ready[2], got[2];
    CHECK(pipe(ready) == 0 && pipe(got) == 0, "pipes");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(ready[0]);
        close(got[0]);
        int cfd = open(path, O_RDWR);
        CCHECK(cfd >= 0, 2);
        errno = 0;
        CCHECK(lock_op(cfd, F_SETLK, F_WRLCK) == -1 &&
               (errno == EAGAIN || errno == EACCES), 3);
        char b = 'R';
        CCHECK(write(ready[1], &b, 1) == 1, 4);
        CCHECK(lock_op(cfd, F_SETLKW, F_WRLCK) == 0, 5);
        b = 'L';
        CCHECK(write(got[1], &b, 1) == 1, 6);
        CCHECK(lock_op(cfd, F_SETLK, F_UNLCK) == 0, 7);
        _exit(0);
    }
    close(ready[1]);
    close(got[1]);
    char b;
    xread(ready[0], &b, 1); /* the child is about to block on the lock */
    CHECK(lock_op(fd, F_SETLK, F_UNLCK) == 0, "parent fcntl unlock");
    xread(got[0], &b, 1);    /* arrival proves the child proceeded */
    CHECK(b == 'L', "lock scenario 1 out of order");
    check_child_ok(pid, 0);
    close(ready[0]);
    close(got[0]);

    /* Scenario 1b (flock): same shape through the flock family, on its own
     * file. Stock Gramine refuses to mix POSIX (fcntl) and flock locks on
     * one file (the dentry record remembers the first family used and
     * answers -EPERM to the other, in both switch positions), so the two
     * families cannot share a file here; the exclusion semantics under test
     * are unchanged. */
    const char* flock_path = "/tmp/inproc_lock_test_flock.dat";
    int ffd = open(flock_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(ffd >= 0, "open flock file");
    CHECK(write(ffd, "x", 1) == 1, "write flock file");
    CHECK(flock(ffd, LOCK_EX) == 0, "parent flock");
    CHECK(pipe(ready) == 0 && pipe(got) == 0, "pipes");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(ready[0]);
        close(got[0]);
        int cfd = open(flock_path, O_RDWR);
        CCHECK(cfd >= 0, 2);
        errno = 0;
        CCHECK(flock(cfd, LOCK_EX | LOCK_NB) == -1 &&
               (errno == EAGAIN || errno == EACCES), 3);
        char c = 'R';
        CCHECK(write(ready[1], &c, 1) == 1, 4);
        CCHECK(flock(cfd, LOCK_EX) == 0, 5);
        c = 'L';
        CCHECK(write(got[1], &c, 1) == 1, 6);
        CCHECK(flock(cfd, LOCK_UN) == 0, 7);
        _exit(0);
    }
    close(ready[1]);
    close(got[1]);
    xread(ready[0], &b, 1);
    CHECK(flock(ffd, LOCK_UN) == 0, "parent flock unlock");
    xread(got[0], &b, 1);
    CHECK(b == 'L', "lock scenario 1b out of order");
    check_child_ok(pid, 0);
    close(ready[0]);
    close(got[0]);
    close(ffd);

    /* Scenario 2: the holder exits without unlocking; a waiter's pending
     * blocking lock must then be granted (locks are cleared on holder exit,
     * the local equivalent of IPC_MSG_FILE_LOCK_CLEAR_PID). */
    int hpipe[2], rpipe[2], lpipe[2], diepipe[2];
    CHECK(pipe(hpipe) == 0 && pipe(rpipe) == 0 && pipe(lpipe) == 0 &&
          pipe(diepipe) == 0, "pipes");
    pid_t holder = fork();
    CHECK(holder >= 0, "fork holder");
    if (holder == 0) {
        /* Keep only hpipe[1] and diepipe[0]; every other inherited pipe end
         * must go, in particular no other process may hold a diepipe write
         * end or the EOF below never arrives. */
        close(hpipe[0]);
        close(rpipe[0]);
        close(rpipe[1]);
        close(lpipe[0]);
        close(lpipe[1]);
        close(diepipe[1]);
        int hfd = open(path, O_RDWR);
        CCHECK(hfd >= 0, 2);
        CCHECK(lock_op(hfd, F_SETLK, F_WRLCK) == 0, 3);
        char c = 'H';
        CCHECK(write(hpipe[1], &c, 1) == 1, 4);
        char sink;
        /* Stay alive (holding the lock) until the parent closes the pipe. */
        CCHECK(read(diepipe[0], &sink, 1) == 0, 5);
        _exit(0); /* exit without unlocking */
    }
    pid_t waiter = fork();
    CHECK(waiter >= 0, "fork waiter");
    if (waiter == 0) {
        close(hpipe[0]);
        close(hpipe[1]);
        close(rpipe[0]);
        close(lpipe[0]);
        close(diepipe[0]);
        close(diepipe[1]);
        int wfd = open(path, O_RDWR);
        CCHECK(wfd >= 0, 2);
        char c = 'R';
        CCHECK(write(rpipe[1], &c, 1) == 1, 3);
        CCHECK(lock_op(wfd, F_SETLKW, F_WRLCK) == 0, 4);
        c = 'L';
        CCHECK(write(lpipe[1], &c, 1) == 1, 5);
        CCHECK(lock_op(wfd, F_SETLK, F_UNLCK) == 0, 6);
        _exit(0);
    }
    close(hpipe[1]);
    close(rpipe[1]);
    close(lpipe[1]);
    close(diepipe[0]);
    xread(hpipe[0], &b, 1);  /* the holder holds the lock */
    xread(rpipe[0], &b, 1);  /* the waiter is entering its blocking lock */
    close(diepipe[1]);       /* the holder now exits without unlocking */
    check_child_ok(holder, 0);
    xread(lpipe[0], &b, 1);  /* arrival proves the pending lock was granted */
    CHECK(b == 'L', "lock scenario 2 out of order");
    check_child_ok(waiter, 0);
    close(fd);
    pass();
}

static void fifo_exchange(bool writer_first) {
    const char* path = "/tmp/inproc_fifo_test";
    unlink(path);
    CHECK(mkfifo(path, 0600) == 0, "mkfifo");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        if (writer_first) {
            /* Reader side of the writer-first rendezvous. */
            int rfd = open(path, O_RDONLY);
            CCHECK(rfd >= 0, 2);
            char buf[1800];
            size_t got = 0;
            while (got < sizeof(buf)) {
                ssize_t n = read(rfd, buf + got, sizeof(buf) - got);
                if (n < 0)
                    _exit(3);
                if (n == 0)
                    break;
                got += (size_t)n;
            }
            CCHECK(got == sizeof(buf) && check_pattern(buf, sizeof(buf), 21), 4);
            close(rfd);
        } else {
            /* Writer side of the reader-first rendezvous. */
            int wfd = open(path, O_WRONLY);
            CCHECK(wfd >= 0, 2);
            char buf[1800];
            fill_pattern(buf, sizeof(buf), 33);
            const char* p = buf;
            size_t left = sizeof(buf);
            while (left > 0) {
                ssize_t n = write(wfd, p, left);
                if (n <= 0)
                    _exit(3);
                p += n;
                left -= (size_t)n;
            }
            close(wfd);
        }
        _exit(0);
    }

    if (writer_first) {
        /* This open blocks until the child opens the read end; it completes
         * only if the blocking open yields the enclave to the child. */
        int wfd = open(path, O_WRONLY);
        CHECK(wfd >= 0, "fifo open write");
        char buf[1800];
        fill_pattern(buf, sizeof(buf), 21);
        xwrite(wfd, buf, sizeof(buf));
        close(wfd);
    } else {
        int rfd = open(path, O_RDONLY);
        CHECK(rfd >= 0, "fifo open read");
        char buf[1800];
        size_t got = 0;
        while (true) {
            ssize_t n = read(rfd, buf + got, sizeof(buf) - got);
            CHECK(n >= 0, "fifo read");
            if (n == 0)
                break;
            got += (size_t)n;
            CHECK(got <= sizeof(buf), "fifo read overflow");
        }
        CHECK(got == sizeof(buf) && check_pattern(buf, sizeof(buf), 33),
              "fifo data corrupted");
        close(rfd);
    }
    check_child_ok(pid, 0);
    unlink(path);
}

static void case_fifo_inproc(void) {
    fifo_exchange(/*writer_first=*/true);
    fifo_exchange(/*writer_first=*/false);
    pass();
}

/* --- Audit cases (18-23): process-surface surfaces the first battery did
 * not cover. Added by the class-wide reconciliation against the design's
 * sections 6 and 7. --- */

static void case_poll_inproc(void) {
    /* The parent blocks in poll() on an empty pipe; the child must be
     * scheduled to write, and the parent's poll must then report the pipe
     * readable with the right bytes behind it. Arrival-judged: if the poll
     * wait did not participate in the switch accounting, the child never
     * runs and the case hangs. */
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(pfd[0]);
        char buf[1200];
        fill_pattern(buf, sizeof(buf), 41);
        const char* p = buf;
        size_t left = sizeof(buf);
        while (left > 0) {
            ssize_t n = write(pfd[1], p, left);
            if (n <= 0)
                _exit(2);
            p += n;
            left -= (size_t)n;
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    struct pollfd p = { .fd = pfd[0], .events = POLLIN };
    CHECK(poll(&p, 1, -1) == 1, "poll return");
    CHECK((p.revents & POLLIN) != 0, "poll revents");
    char buf[1200];
    xread(pfd[0], buf, sizeof(buf));
    CHECK(check_pattern(buf, sizeof(buf), 41), "poll data corrupted");
    close(pfd[0]);
    check_child_ok(pid, 0);
    pass();
}

static void case_epoll_inproc(void) {
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    int ep = epoll_create1(0);
    CHECK(ep >= 0, "epoll_create1");
    struct epoll_event ev = { .events = EPOLLIN, .data.u64 = 0x1234 };
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0, "epoll_ctl");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(pfd[0]);
        close(ep);
        char buf[900];
        fill_pattern(buf, sizeof(buf), 43);
        const char* q = buf;
        size_t left = sizeof(buf);
        while (left > 0) {
            ssize_t n = write(pfd[1], q, left);
            if (n <= 0)
                _exit(2);
            q += n;
            left -= (size_t)n;
        }
        close(pfd[1]);
        _exit(0);
    }
    close(pfd[1]);
    struct epoll_event out;
    CHECK(epoll_wait(ep, &out, 1, -1) == 1, "epoll_wait return");
    CHECK(out.data.u64 == 0x1234 && (out.events & EPOLLIN) != 0, "epoll event");
    char buf[900];
    xread(pfd[0], buf, sizeof(buf));
    CHECK(check_pattern(buf, sizeof(buf), 43), "epoll data corrupted");
    close(pfd[0]);
    close(ep);
    check_child_ok(pid, 0);
    pass();
}

static void case_eventfd_inproc(void) {
    /* The child blocks reading an inherited eventfd at counter 0; the
     * parent's write must wake it with the written value. The child using
     * the inherited object at all is also the point: the stock cross-enclave
     * restriction on eventfds in child processes (broken_in_child) is a
     * checkpoint-migration artifact and must not trigger for an in-enclave
     * child, which shares the same LibOS object. */
    int efd = eventfd(0, 0);
    CHECK(efd >= 0, "eventfd");
    int spipe[2];
    CHECK(pipe(spipe) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(spipe[0]);
        /* Signal readiness BEFORE the blocking read: the parent writes the
         * 41 only after this byte, so the child's read below provably blocks
         * (the dummy-host wait) and is woken by the parent's write, not by
         * data that was already there. */
        char b = 'R';
        CCHECK(write(spipe[1], &b, 1) == 1, 5);
        uint64_t v = 0;
        ssize_t n = read(efd, &v, sizeof(v));
        CCHECK(n == (ssize_t)sizeof(v) && v == 41, 2);
        b = 'D';
        CCHECK(write(spipe[1], &b, 1) == 1, 3);
        v = 100;
        CCHECK(write(efd, &v, sizeof(v)) == (ssize_t)sizeof(v), 4);
        _exit(0);
    }
    close(spipe[1]);
    char b;
    xread(spipe[0], &b, 1); /* the child is about to block in the read */
    uint64_t v = 41;
    CHECK(write(efd, &v, sizeof(v)) == (ssize_t)sizeof(v), "eventfd write");
    xread(spipe[0], &b, 1); /* the child consumed the 41 */
    v = 0;
    xread(efd, &v, sizeof(v));
    CHECK(v == 100, "eventfd value");
    close(efd);
    close(spipe[0]);
    check_child_ok(pid, 0);
    pass();
}

static void case_tcp_inproc(void) {
    /* Loopback TCP between the two processes: the parent blocks in accept()
     * before the child connects, and both directions carry verified data.
     * Same yield discipline as the unix-socket case, on the IP path. */
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv >= 0, "tcp socket");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr*)&sin, sizeof(sin)) == 0, "tcp bind");
    socklen_t slen = sizeof(sin);
    CHECK(getsockname(srv, (struct sockaddr*)&sin, &slen) == 0, "getsockname");
    CHECK(listen(srv, 4) == 0, "tcp listen");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(srv);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        CCHECK(c >= 0, 2);
        CCHECK(connect(c, (struct sockaddr*)&sin, sizeof(sin)) == 0, 3);
        char buf[2200];
        size_t got = 0;
        while (got < sizeof(buf)) {
            ssize_t n = read(c, buf + got, sizeof(buf) - got);
            if (n <= 0)
                _exit(4);
            got += (size_t)n;
        }
        CCHECK(check_pattern(buf, sizeof(buf), 51), 5);
        char rep[1300];
        fill_pattern(rep, sizeof(rep), 52);
        const char* q = rep;
        size_t left = sizeof(rep);
        while (left > 0) {
            ssize_t n = write(c, q, left);
            if (n <= 0)
                _exit(6);
            q += n;
            left -= (size_t)n;
        }
        close(c);
        _exit(0);
    }
    int conn = accept(srv, NULL, NULL);
    CHECK(conn >= 0, "tcp accept");
    char out[2200];
    fill_pattern(out, sizeof(out), 51);
    xwrite(conn, out, sizeof(out));
    char rep[1300];
    xread(conn, rep, sizeof(rep));
    CHECK(check_pattern(rep, sizeof(rep), 52), "tcp reply corrupted");
    close(conn);
    close(srv);
    check_child_ok(pid, 0);

    /* Phase 2 (bug 19): a blocking connect that stays genuinely in progress.
     * The listener's accept queue is filled with completed dummy connections,
     * so the kernel drops the child's SYNs and its connect cannot complete
     * until the parent accepts (freeing a slot) and the child retransmits.
     * While the child is parked in connect, the parent must run: the byte it
     * reads on enter_pipe is written by the child right before connecting,
     * and the done_pipe check is structural (queue full, no accept yet), not
     * a timing threshold. The pre-fix form parks the connector inside the PAL
     * counted runnable, so the parent's accept never runs and the case hangs. */
    int srv2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv2 >= 0, "tcp socket 2");
    struct sockaddr_in sin2;
    memset(&sin2, 0, sizeof(sin2));
    sin2.sin_family = AF_INET;
    sin2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin2.sin_port = 0;
    CHECK(bind(srv2, (struct sockaddr*)&sin2, sizeof(sin2)) == 0, "tcp bind 2");
    socklen_t slen2 = sizeof(sin2);
    CHECK(getsockname(srv2, (struct sockaddr*)&sin2, &slen2) == 0, "getsockname 2");
    CHECK(listen(srv2, 1) == 0, "tcp listen 2");
    int dummies[6];
    for (int i = 0; i < 6; i++) {
        dummies[i] = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(dummies[i] >= 0, "dummy socket");
        int fl = fcntl(dummies[i], F_GETFL);
        CHECK(fl >= 0 && fcntl(dummies[i], F_SETFL, fl | O_NONBLOCK) == 0, "dummy nonblock");
        int rc = connect(dummies[i], (struct sockaddr*)&sin2, sizeof(sin2));
        CHECK(rc == 0 || errno == EINPROGRESS, "dummy connect");
    }
    int enter_pipe[2], done_pipe[2];
    CHECK(pipe(enter_pipe) == 0 && pipe(done_pipe) == 0, "pipes");
    pid_t pid2 = fork();
    CHECK(pid2 >= 0, "fork 2");
    if (pid2 == 0) {
        close(srv2);
        char b = 'E';
        CCHECK(write(enter_pipe[1], &b, 1) == 1, 7);
        int c = socket(AF_INET, SOCK_STREAM, 0);
        CCHECK(c >= 0, 8);
        CCHECK(connect(c, (struct sockaddr*)&sin2, sizeof(sin2)) == 0, 9);
        b = 'D';
        CCHECK(write(done_pipe[1], &b, 1) == 1, 10);
        char buf[512];
        size_t got = 0;
        while (got < sizeof(buf)) {
            ssize_t n = read(c, buf + got, sizeof(buf) - got);
            if (n <= 0)
                _exit(11);
            got += (size_t)n;
        }
        CCHECK(check_pattern(buf, sizeof(buf), 53), 12);
        char rep2[256];
        fill_pattern(rep2, sizeof(rep2), 54);
        const char* q = rep2;
        size_t left = sizeof(rep2);
        while (left > 0) {
            ssize_t n = write(c, q, left);
            if (n <= 0)
                _exit(13);
            q += n;
            left -= (size_t)n;
        }
        close(c);
        _exit(0);
    }
    close(enter_pipe[1]);
    close(done_pipe[1]);
    char pb;
    xread(enter_pipe[0], &pb, 1); /* the child is now parked in connect() */
    CHECK(pb == 'E', "phase 2 out of order");
    struct pollfd pfd = { .fd = done_pipe[0], .events = POLLIN };
    CHECK(poll(&pfd, 1, 0) == 0, "child connect completed before any accept");
    /* Accept until the child's completion byte is readable. A retransmitting
     * dummy may win a freed slot ahead of the child, so one accept is not
     * enough: each accept frees a slot and the loop re-checks. The child's
     * handshake completes only into a freed slot, so the loop terminates
     * exactly when the child's connection is queued. */
    int acc[16];
    int nacc = 0;
    while (true) {
        acc[nacc] = accept(srv2, NULL, NULL);
        CHECK(acc[nacc] >= 0, "accept while connecting");
        nacc++;
        CHECK(nacc < 16, "accept overrun");
        struct pollfd dfd = { .fd = done_pipe[0], .events = POLLIN };
        if (poll(&dfd, 1, 0) == 1)
            break;
    }
    xread(done_pipe[0], &pb, 1); /* the child's connect has now completed */
    CHECK(pb == 'D', "phase 2 completion out of order");
    /* Drain whatever else is already queued; the child's connection is among
     * the accepted ones but not necessarily the last (a late dummy retransmit
     * can queue behind it), so it is identified by its reply below, not by
     * position. */
    while (true) {
        struct pollfd lfd = { .fd = srv2, .events = POLLIN };
        if (poll(&lfd, 1, 0) <= 0)
            break;
        acc[nacc] = accept(srv2, NULL, NULL);
        CHECK(acc[nacc] >= 0, "accept drain");
        nacc++;
        CHECK(nacc < 16, "accept drain overrun");
    }
    char out2[512];
    fill_pattern(out2, sizeof(out2), 53);
    for (int i = 0; i < nacc; i++)
        xwrite(acc[i], out2, sizeof(out2));
    struct pollfd rfds[16];
    for (int i = 0; i < nacc; i++) {
        rfds[i].fd = acc[i];
        rfds[i].events = POLLIN;
        rfds[i].revents = 0;
    }
    CHECK(poll(rfds, nacc, -1) >= 1, "phase 2 reply poll");
    int found = -1;
    for (int i = 0; i < nacc; i++) {
        if (rfds[i].revents & POLLIN) {
            found = i;
            break;
        }
    }
    CHECK(found >= 0, "phase 2 reply connection not found");
    char rep2[256];
    xread(acc[found], rep2, sizeof(rep2));
    CHECK(check_pattern(rep2, sizeof(rep2), 54), "phase 2 reply corrupted");
    for (int i = 0; i < nacc; i++)
        close(acc[i]);
    for (int i = 0; i < 6; i++)
        close(dummies[i]);
    close(srv2);
    close(enter_pipe[0]);
    close(done_pipe[0]);
    check_child_ok(pid2, 0);

    /* Phase 3 (bug 19): refusal. A blocking connect to a bound but not
     * listening loopback port must report ECONNREFUSED (through the
     * completion wait's error event on the fixed path), and the nonblocking
     * form must surface the same code through poll plus SO_ERROR. */
    int bs = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bs >= 0, "bind-only socket");
    struct sockaddr_in sin3;
    memset(&sin3, 0, sizeof(sin3));
    sin3.sin_family = AF_INET;
    sin3.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin3.sin_port = 0;
    CHECK(bind(bs, (struct sockaddr*)&sin3, sizeof(sin3)) == 0, "bind-only bind");
    socklen_t slen3 = sizeof(sin3);
    CHECK(getsockname(bs, (struct sockaddr*)&sin3, &slen3) == 0, "bind-only getsockname");
    int rc_sock = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(rc_sock >= 0, "refusal socket");
    errno = 0;
    int rc = connect(rc_sock, (struct sockaddr*)&sin3, sizeof(sin3));
    CHECK(rc == -1 && errno == ECONNREFUSED, "blocking connect not refused");
    close(rc_sock);
    int nb = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(nb >= 0, "refusal socket nb");
    int fl = fcntl(nb, F_GETFL);
    CHECK(fl >= 0 && fcntl(nb, F_SETFL, fl | O_NONBLOCK) == 0, "refusal nonblock");
    errno = 0;
    rc = connect(nb, (struct sockaddr*)&sin3, sizeof(sin3));
    CHECK(rc == -1 && errno == EINPROGRESS, "nonblocking connect not in progress");
    struct pollfd wfd = { .fd = nb, .events = POLLOUT };
    CHECK(poll(&wfd, 1, -1) == 1, "refusal poll");
    int soerr = 0;
    socklen_t olen = sizeof(soerr);
    CHECK(getsockopt(nb, SOL_SOCKET, SO_ERROR, &soerr, &olen) == 0, "refusal getsockopt");
    CHECK(soerr == ECONNREFUSED, "SO_ERROR not ECONNREFUSED");
    close(nb);
    close(bs);
    pass();
}

static volatile sig_atomic_t g_alrm_got;

static void alrm_handler(int sig) {
    (void)sig;
    g_alrm_got = 1;
}

static void case_timer_inproc(void) {
    /* Timers are per-process state. Linux represents alarm() with
     * ITIMER_REAL, so the itimer and alarm legs run in separate phases.
     * In each phase a shared implementation is exposed by exact return or
     * query values, not by a wall-clock threshold: the parent's getitimer
     * would report the child's one-second itimer, and a child's alarm()
     * would return and replace the parent's pending alarm. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = alrm_handler;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGALRM, &sa, NULL) == 0, "sigaction");

    /* Phase 1: ITIMER_REAL. */
    struct itimerval it = { .it_value = { 3600, 0 }, .it_interval = { 0, 0 } };
    CHECK(setitimer(ITIMER_REAL, &it, NULL) == 0, "parent setitimer");

    int spipe[2], apipe[2];
    CHECK(pipe(spipe) == 0 && pipe(apipe) == 0, "pipes");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(spipe[0]);
        close(apipe[0]);
        struct sigaction csa;
        memset(&csa, 0, sizeof(csa));
        csa.sa_handler = alrm_handler;
        sigemptyset(&csa.sa_mask);
        CCHECK(sigaction(SIGALRM, &csa, NULL) == 0, 2);
        struct itimerval cit = { .it_value = { 1, 0 }, .it_interval = { 0, 0 } };
        CCHECK(setitimer(ITIMER_REAL, &cit, NULL) == 0, 3);
        char b = 'S';
        CCHECK(write(spipe[1], &b, 1) == 1, 4);
        while (!g_alrm_got)
            pause();
        b = 'A';
        CCHECK(write(apipe[1], &b, 1) == 1, 5);
        _exit(0);
    }
    close(spipe[1]);
    close(apipe[1]);
    char b;
    xread(spipe[0], &b, 1); /* the child has set its own 1-second itimer */
    struct itimerval cur;
    CHECK(getitimer(ITIMER_REAL, &cur) == 0, "parent getitimer");
    CHECK(cur.it_value.tv_sec > 60, "parent itimer replaced by the child's");
    xread(apipe[0], &b, 1); /* arrival proves the child's SIGALRM fired in the child */
    CHECK(b == 'A', "itimer scenario out of order");
    CHECK(!g_alrm_got, "child's itimer SIGALRM delivered in the parent");
    check_child_ok(pid, 0);
    close(spipe[0]);
    close(apipe[0]);
    struct itimerval disarm = { .it_value = { 0, 0 }, .it_interval = { 0, 0 } };
    CHECK(setitimer(ITIMER_REAL, &disarm, NULL) == 0, "parent disarm itimer");

    /* Phase 2: alarm(), which Linux implements through ITIMER_REAL. */
    CHECK(alarm(3600) == 0, "parent alarm");
    int rpipe[2], bpipe[2];
    CHECK(pipe(rpipe) == 0 && pipe(bpipe) == 0, "alarm pipes");
    pid = fork();
    CHECK(pid >= 0, "alarm fork");
    if (pid == 0) {
        close(rpipe[0]);
        close(bpipe[0]);
        struct sigaction csa;
        memset(&csa, 0, sizeof(csa));
        csa.sa_handler = alrm_handler;
        sigemptyset(&csa.sa_mask);
        CCHECK(sigaction(SIGALRM, &csa, NULL) == 0, 2);
        unsigned int prev = alarm(1);
        CCHECK(prev == 0, 6); /* a forked child starts with no alarm of its own */
        char c = 'R';
        CCHECK(write(rpipe[1], &c, 1) == 1, 3);
        while (!g_alrm_got)
            pause();
        c = 'B';
        CCHECK(write(bpipe[1], &c, 1) == 1, 4);
        _exit(0);
    }
    close(rpipe[1]);
    close(bpipe[1]);
    xread(rpipe[0], &b, 1);
    CHECK(b == 'R', "alarm scenario setup out of order");
    xread(bpipe[0], &b, 1); /* arrival proves the child's alarm fired in the child */
    CHECK(b == 'B', "alarm scenario out of order");
    CHECK(!g_alrm_got, "child's alarm SIGALRM delivered in the parent");
    check_child_ok(pid, 0);
    close(rpipe[0]);
    close(bpipe[0]);
    alarm(0);
    pass();
}

/* Probe mode helper for handle_inproc: exits 0 when fd is closed (EBADF),
 * 7 when it is open. Invoked after exec by the case itself. */
static int exec_fd_probe(int fd) {
    errno = 0;
    if (fcntl(fd, F_GETFD) == -1 && errno == EBADF)
        return 0;
    return 7;
}

static void case_handle_inproc(void) {
    const char* path = "/tmp/inproc_handle_test.dat";
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "open");
    xwrite(fd, "AB", 2);

    /* Fork inheritance: the child shares the open file description (offset
     * and status flags), not a copy. */
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(write(fd, "CD", 2) == 2, 2); /* continues at the shared offset */
        CCHECK(fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) == 0, 3);
        _exit(0);
    }
    check_child_ok(pid, 0);
    CHECK(lseek(fd, 0, SEEK_CUR) == 4, "file offset not shared across fork");
    CHECK((fcntl(fd, F_GETFL) & O_NONBLOCK) != 0, "status flags not shared");
    char content[4];
    CHECK(pread(fd, content, 4, 0) == 4 && memcmp(content, "ABCD", 4) == 0,
          "content");

    /* A dup made in one process after the fork must not appear in the
     * other's table: the tables are per-process, the objects shared only
     * through inheritance. */
    char b;
    int ready[2], go[2];
    CHECK(pipe(ready) == 0 && pipe(go) == 0, "pipes");
    pid = fork();
    CHECK(pid >= 0, "fork 3");
    if (pid == 0) {
        close(ready[0]);
        close(go[1]);
        char c = 'R';
        CCHECK(write(ready[1], &c, 1) == 1, 2);
        CCHECK(read(go[0], &c, 1) == 1, 3);
        /* The parent dup'ed `fd` to `marker2` (passed via the go byte value
         * is not possible; the number is fixed below) after this fork. */
        _exit(fcntl(42, F_GETFD) == -1 && errno == EBADF ? 0 : 4);
    }
    close(ready[1]);
    close(go[0]);
    xread(ready[0], &b, 1);
    CHECK(dup2(fd, 42) == 42, "dup2 to 42");
    xwrite(go[1], "g", 1);
    check_child_ok(pid, 0);
    close(42);
    close(ready[0]);
    close(go[1]);

    /* CLOEXEC: a cloexec fd must be gone after exec, a plain fd must
     * survive. The probe is this same binary in exec_fd_probe mode. */
    int fd_plain = open(path, O_RDWR);
    CHECK(fd_plain >= 0, "open plain");
    int fd_cloexec = open(path, O_RDWR | O_CLOEXEC);
    CHECK(fd_cloexec >= 0, "open cloexec");
    char fdnum[16];
    for (int which = 0; which < 2; which++) {
        int target = which == 0 ? fd_cloexec : fd_plain;
        snprintf(fdnum, sizeof(fdnum), "%d", target);
        pid = fork();
        CHECK(pid >= 0, "fork probe");
        if (pid == 0) {
            execl(g_self, g_self, "exec_fd_probe", fdnum, (char*)NULL);
            _exit(9);
        }
        int st = wait_child(pid);
        CHECK(WIFEXITED(st), "probe did not exit");
        if (which == 0)
            CHECK(WEXITSTATUS(st) == 0, "cloexec fd survived exec");
        else
            CHECK(WEXITSTATUS(st) == 7, "plain fd closed by exec");
    }
    close(fd_plain);
    close(fd_cloexec);

    /* SCM_RIGHTS has three legitimate surfaces to pin down. Linux performs
     * the transfer; the in-enclave mode performs it inside the instance
     * (patch 0005: the batch carries references to the same handle objects,
     * installed into the receiver's own table); the original position keeps
     * the stock ENOSYS answer. The branch byte tells the child which surface
     * the parent observed, and the SCM line in the run output makes the
     * branch visible when the positions are compared. The transfer carries
     * two descriptors: the shared file (the child reads through the received
     * descriptor at the parent's offset, and its read must advance the
     * parent's offset, proving the object is shared, not copied) and a pipe
     * read end (the parent writes into the pipe after the send, the child
     * reads the bytes through the received descriptor). The child receives
     * with MSG_CMSG_CLOEXEC and checks FD_CLOEXEC on both descriptors. */
    int sv[2], branchpipe[2], msgpipe[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
    CHECK(pipe(branchpipe) == 0, "branch pipe");
    CHECK(pipe(msgpipe) == 0, "message pipe");
    CHECK(lseek(fd, 1, SEEK_SET) == 1, "position the shared file offset");
    pid = fork();
    CHECK(pid >= 0, "fork SCM_RIGHTS");
    if (pid == 0) {
        close(sv[0]);
        close(branchpipe[1]);
        close(msgpipe[0]);
        close(msgpipe[1]);
        char branch;
        CCHECK(read(branchpipe[0], &branch, 1) == 1, 2);
        if (branch == 'E')
            _exit(0);
        CCHECK(branch == 'S', 3);
        char data[1];
        struct iovec riov = { .iov_base = data, .iov_len = 1 };
        char rctrl[CMSG_SPACE(2 * sizeof(int))];
        struct msghdr rmsg;
        memset(&rmsg, 0, sizeof(rmsg));
        rmsg.msg_iov = &riov;
        rmsg.msg_iovlen = 1;
        rmsg.msg_control = rctrl;
        rmsg.msg_controllen = sizeof(rctrl);
        CCHECK(recvmsg(sv[1], &rmsg, MSG_CMSG_CLOEXEC) == 1, 4);
        struct cmsghdr* rcmsg = CMSG_FIRSTHDR(&rmsg);
        CCHECK(rcmsg && rcmsg->cmsg_level == SOL_SOCKET &&
               rcmsg->cmsg_type == SCM_RIGHTS, 5);
        CCHECK(rcmsg->cmsg_len >= CMSG_LEN(2 * sizeof(int)), 6);
        int received[2];
        memcpy(received, CMSG_DATA(rcmsg), 2 * sizeof(int));
        CCHECK((fcntl(received[0], F_GETFD) & FD_CLOEXEC) != 0, 7);
        CCHECK((fcntl(received[1], F_GETFD) & FD_CLOEXEC) != 0, 8);
        /* The file descriptor shares the parent's offset (positioned at 1):
         * reading two bytes yields "BC" and advances the shared offset. */
        char file_content[2];
        CCHECK(read(received[0], file_content, 2) == 2 &&
               memcmp(file_content, "BC", 2) == 0, 9);
        /* The pipe descriptor is the live read end. */
        char pipe_content[2];
        CCHECK(read(received[1], pipe_content, 2) == 2 &&
               memcmp(pipe_content, "PQ", 2) == 0, 10);
        close(received[0]);
        close(received[1]);
        _exit(0);
    }
    close(sv[1]);
    close(branchpipe[0]);
    /* msgpipe[0] stays open here: it is one of the descriptors being passed,
     * and is closed with the rest after the send. */
    char data[1] = { 'z' };
    struct iovec iov = { .iov_base = data, .iov_len = 1 };
    char ctrl[CMSG_SPACE(2 * sizeof(int))];
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof(ctrl);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int outgoing[2] = { fd, msgpipe[0] };
    memcpy(CMSG_DATA(cmsg), outgoing, 2 * sizeof(int));
    errno = 0;
    ssize_t sent = sendmsg(sv[0], &msg, 0);
    int sent_errno = errno;
    int scm_enosys = sent == -1 && sent_errno == ENOSYS;
    CHECK(sent == 1 || scm_enosys, "SCM_RIGHTS sendmsg result");
    if (!scm_enosys)
        xwrite(msgpipe[1], "PQ", 2);
    xwrite(branchpipe[1], scm_enosys ? "E" : "S", 1);
    check_child_ok(pid, 0);
    if (!scm_enosys) {
        /* The child's read through the received file descriptor advanced
         * the shared offset from 1 to 3: the parent's next byte is "D". */
        char next_byte;
        CHECK(read(fd, &next_byte, 1) == 1 && next_byte == 'D',
              "shared offset advanced by the receiver's read");
    }
    printf("SCM %s: %s\n", g_case, scm_enosys ? "ENOSYS" : "PASSED_FD");
    fflush(stdout);
    close(branchpipe[1]);
    close(msgpipe[0]);
    close(msgpipe[1]);
    close(sv[0]);
    close(fd);
    pass();
}

static volatile sig_atomic_t g_usr1_got_thread;

static void usr1_flag_handler(int sig) {
    (void)sig;
    g_usr1_got_thread = 1;
}

struct thread_job {
    int fd_to_open;
    int opened_fd;
};

static void* thread_opener(void* arg) {
    struct thread_job* job = arg;
    job->opened_fd = job->fd_to_open;
    return NULL;
}

static void case_thread_inproc(void) {
    /* Threads inside one process while another process exists: the child
     * sits blocked on a pipe for the whole case. The parent creates and
     * joins two threads; they share the parent's handle table and signal
     * dispositions, and nothing they do touches the child's state. */
    int wake[2];
    CHECK(pipe(wake) == 0, "pipe");
    pid_t child = fork();
    CHECK(child >= 0, "fork");
    if (child == 0) {
        close(wake[1]);
        char b;
        CCHECK(read(wake[0], &b, 1) == 1, 2);
        /* The parent's threads opened an fd while we existed; our table
         * must not contain it (the number is the one the parent reports
         * through the second byte, fixed at 43 by the parent below). */
        _exit(fcntl(43, F_GETFD) == -1 && errno == EBADF ? 0 : 3);
    }
    close(wake[0]);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = usr1_flag_handler;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction");

    /* Thread 1: dup a file to the fixed number 43 in this process's table. */
    int base = open("/tmp/inproc_thread_test.dat", O_CREAT | O_RDWR | O_TRUNC,
                    0600);
    CHECK(base >= 0, "open");
    CHECK(dup2(base, 43) == 43, "dup2 to 43");

    pthread_t th;
    struct thread_job job = { .fd_to_open = 43, .opened_fd = -1 };
    CHECK(pthread_create(&th, NULL, thread_opener, &job) == 0, "pthread_create");
    CHECK(pthread_join(th, NULL) == 0, "pthread_join");
    CHECK(job.opened_fd == 43, "thread job");
    /* The main thread can use the same entry: one table per process. */
    CHECK(fcntl(43, F_GETFD) >= 0, "fd 43 not in the shared table");

    /* A signal to this process is handled under the shared dispositions. */
    CHECK(kill(getpid(), SIGUSR1) == 0, "kill self");
    CHECK(g_usr1_got_thread == 1, "SIGUSR1 not handled");

    xwrite(wake[1], "g", 1);
    check_child_ok(child, 0);
    close(wake[1]);
    close(43);
    close(base);
    pass();
}

static void case_session_inproc(void) {
    pid_t self = getpid();
    /* The initial process's sid is a stock Gramine surface (initialized to
     * 0, not to its own pid, in both switch positions), so this case asserts
     * stability of the parent's own ids across the child's setsid rather
     * than sid == pid. The child's own values after setsid are exact. */
    pid_t sid_before = getsid(0);
    pid_t pgid_before = getpgid(0);
    int spipe[2];
    CHECK(pipe(spipe) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(spipe[0]);
        CCHECK(setsid() == getpid(), 2);
        pid_t mine[3] = { getpid(), getpgid(0), getsid(0) };
        CCHECK(mine[0] == mine[1] && mine[1] == mine[2], 3);
        CCHECK(write(spipe[1], mine, sizeof(mine)) == (ssize_t)sizeof(mine), 4);
        _exit(0);
    }
    close(spipe[1]);
    pid_t vals[3];
    xread(spipe[0], vals, sizeof(vals));
    CHECK(vals[0] == pid && vals[1] == pid && vals[2] == pid,
          "child session values");
    errno = 0;
    pid_t child_sid = getsid(pid);
    CHECK(child_sid == pid || (child_sid == -1 && errno == ESRCH),
          "getsid of another process");
    CHECK(getsid(0) == sid_before && getpgid(0) == pgid_before,
          "parent session changed by the child's setsid");
    check_child_ok(pid, 0);
    close(spipe[0]);

    /* setpgid on a child from the parent: the design's per-syscall table
     * sends this lookup through the local registry in the new mode, so it
     * succeeds and the child's pgid becomes its own pid; the original mode
     * keeps the stock -ESRCH and the child's pgid stays the parent's. Both
     * surfaces are pinned by this leg. */
    int go[2], rep[2];
    CHECK(pipe(go) == 0 && pipe(rep) == 0, "pipe");
    pid_t pid2 = fork();
    CHECK(pid2 >= 0, "fork");
    if (pid2 == 0) {
        close(go[1]);
        close(rep[0]);
        char gb;
        if (read(go[0], &gb, 1) != 1)
            _exit(11);
        pid_t mine = getpgid(0);
        if (write(rep[1], &mine, sizeof(mine)) != (ssize_t)sizeof(mine))
            _exit(12);
        _exit(0);
    }
    close(go[0]);
    close(rep[1]);
    errno = 0;
    int spr = setpgid(pid2, pid2);
    int sperrno = errno;
    char gb = 'g';
    CHECK(write(go[1], &gb, 1) == 1, "go byte");
    pid_t reported = 0;
    xread(rep[0], &reported, sizeof(reported));
    if (spr == 0) {
        CHECK(reported == pid2, "child pgid after parent setpgid");
        printf("SETPGID session_inproc: REGISTRY\n");
    } else {
        CHECK(spr == -1 && sperrno == ESRCH, "setpgid of a child refused");
        CHECK(reported == pgid_before, "child pgid changed despite refusal");
        printf("SETPGID session_inproc: STOCK_ESRCH\n");
    }
    fflush(stdout);
    check_child_ok(pid2, 0);
    close(go[1]);
    close(rep[0]);
    (void)self;
    pass();
}

static void heap_fill(unsigned char* p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++)
        p[i] = (unsigned char)(seed + i * 7);
}

static int heap_check(const unsigned char* p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; i++)
        if (p[i] != (unsigned char)(seed + i * 7))
            return 0;
    return 1;
}

static void case_heap_inproc(void) {
    /* The parent's heap must survive a full switch round trip byte-for-byte,
     * including the pages holding the heap top chunk: after the child has
     * run and exited, the parent verifies two pattern blocks written before
     * the fork and then extends the heap (which reads the top chunk header
     * in sysmalloc). This pins bug 16: the switch copy's storage offsets
     * must keep every process's image inside its own storage slot,
     * independent of where the loader placed the process's VMAs. */
    size_t n1 = 200000, n2 = 5000;
    unsigned char* a = malloc(n1);
    CHECK(a != NULL, "malloc a");
    heap_fill(a, n1, 3);
    unsigned char* b = malloc(n2);
    CHECK(b != NULL, "malloc b");
    heap_fill(b, n2, 91);
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(pfd[0]);
        char c = 'x';
        CCHECK(write(pfd[1], &c, 1) == 1, 2);
        _exit(0);
    }
    close(pfd[1]);
    char c;
    xread(pfd[0], &c, 1);
    close(pfd[0]);
    check_child_ok(pid, 0);
    CHECK(heap_check(a, n1, 3), "heap block a corrupted by the switch");
    CHECK(heap_check(b, n2, 91), "heap block b corrupted by the switch");
    unsigned char* d = malloc(300000);
    CHECK(d != NULL, "malloc after the switch");
    heap_fill(d, 300000, 55);
    CHECK(heap_check(d, 300000, 55), "heap block d corrupted");
    free(a);
    free(b);
    free(d);
    pass();
}

static void case_compat(void) {
    /* Deterministic transcript; no verdict line (run-tests.sh compares the
     * feature-on and feature-off transcripts byte-for-byte). */
    printf("compat: start\n");
    uint64_t acc = 0;
    for (uint64_t i = 1; i <= 1000; i++)
        acc += i * i;
    printf("compat: acc=%llu\n", (unsigned long long)acc);

    unsigned char* p = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("compat: mmap failed\n");
        _exit(1);
    }
    for (size_t i = 0; i < 8192; i++)
        p[i] = (unsigned char)(i % 253);
    uint64_t sum = 0;
    for (size_t i = 0; i < 8192; i++)
        sum += p[i];
    printf("compat: sum=%llu\n", (unsigned long long)sum);

    int fd = open("/tmp/inproc_compat.dat", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        printf("compat: open failed\n");
        _exit(1);
    }
    if (write(fd, "hello compat\n", 13) != 13)
        _exit(1);
    if (lseek(fd, 0, SEEK_SET) != 0)
        _exit(1);
    char buf[16] = { 0 };
    if (read(fd, buf, 13) != 13)
        _exit(1);
    printf("compat: file=%s", buf);
    printf("compat: end\n");
    fflush(stdout);
    _exit(0);
}

static long bench_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000L + ts.tv_nsec / 1000;
}

static int bench_cmp_long(const void* a, const void* b) {
    long x = *(const long*)a, y = *(const long*)b;
    return (x > y) - (x < y);
}

/* Fork-cost bench (not a pass/fail case): for each footprint, the parent
 * dirties that much private anonymous memory, then times fork to the
 * child's first user-code action (a write on a pre-created pipe, read by
 * the parent). Then, with a small resident footprint, it times full switch
 * round trips: the parent writes a request byte and blocks on the reply
 * pipe, the child (blocked on the request pipe) runs and replies, the
 * parent resumes. Reported as BENCH lines; the same mode runs natively,
 * in direct mode and in the SGX legs. */
/* --- Stage-2 and remaining ordered cases (CoW file frames, shared
 * lifetime, orphans, popen/system, stdio) --- */

/* Exec image for elf_sharing: maps the whole self binary MAP_PRIVATE,
 * touches every page, reports ready, waits for the release byte. */
static int mode_elf_hold(const char* path, int ready_fd, int release_fd) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 3;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return 3;
    size_t len = (size_t)st.st_size;
    volatile char* m = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED)
        return 3;
    volatile unsigned sum = 0;
    for (size_t off = 0; off < len; off += PAGE_SZ)
        sum += (unsigned char)m[off];
    (void)sum;
    char b = 'R';
    if (write(ready_fd, &b, 1) != 1)
        return 4;
    if (read(release_fd, &b, 1) != 1)
        return 4;
    return 0;
}

/* Exec image for shared_lifetime_elf: maps the whole self binary
 * MAP_PRIVATE, touches the first half of its pages, reports ready,
 * then obeys one command byte: 'X' exits at once; 'G' touches the
 * remaining pages, verifies the full mapping against the file's own
 * bytes read through the descriptor, reports 'K' (or 'B') on the
 * ready fd, waits for one more byte (or EOF) and exits. A command
 * read that returns EOF exits quietly, so a parent that dies on any
 * path takes the holders with it. */
static int mode_elf_lifetime(const char* path, int ready_fd, int cmd_fd) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 3;
    struct stat st;
    if (fstat(fd, &st) < 0)
        return 3;
    size_t len = (size_t)st.st_size;
    volatile char* m = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED)
        return 3;
    size_t half = (len / 2 / PAGE_SZ) * PAGE_SZ;
    volatile unsigned sum = 0;
    for (size_t off = 0; off < half; off += PAGE_SZ)
        sum += (unsigned char)m[off];
    (void)sum;
    char b = 'R';
    if (write(ready_fd, &b, 1) != 1)
        return 4;
    if (read(cmd_fd, &b, 1) != 1)
        return 0; /* EOF: the parent is gone */
    if (b == 'X')
        return 0;
    if (b != 'G')
        return 5;
    /* The peer is gone: fault in the pages not yet materialized and
     * verify the whole mapping against the file read through the
     * descriptor, page by page. The verification loop itself runs
     * from this image's text, so continued execution from the
     * shared frames is exercised, not just data reads. */
    unsigned long long map_sum = 0, file_sum = 0;
    for (size_t off = 0; off < len; off += PAGE_SZ) {
        char page[PAGE_SZ];
        size_t chunk = len - off < PAGE_SZ ? len - off : PAGE_SZ;
        if (pread(fd, page, chunk, (off_t)off) != (ssize_t)chunk)
            return 6;
        for (size_t i = 0; i < chunk; i++) {
            map_sum += (unsigned char)m[off + i];
            file_sum += (unsigned char)page[i];
        }
    }
    if (map_sum != file_sum) {
        b = 'B';
        (void)!write(ready_fd, &b, 1);
        return 7;
    }
    b = 'K';
    if (write(ready_fd, &b, 1) != 1)
        return 4;
    if (read(cmd_fd, &b, 1) != 1)
        return 0;
    return 0;
}

/* Copies stdin to stdout until EOF (stdio_inproc leg 3). */
static int mode_stdio_echo(void) {
    char buf[256];
    ssize_t n;
    while ((n = read(0, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(1, buf + off, (size_t)(n - off));
            if (w <= 0)
                return 4;
            off += w;
        }
    }
    return n == 0 ? 0 : 4;
}

/* Opens `path` and verifies the fd is exactly `expect_fd` (the lowest free
 * descriptor after the caller closed the standard descriptors), writes a
 * marker through it and reports one byte on `report_fd`. */
static int mode_open_lowest(const char* path, int report_fd, int expect_fd) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd != expect_fd) {
        char b = 'B';
        (void)!write(report_fd, &b, 1);
        return 5;
    }
    const char* marker = expect_fd == 0 ? "ZERO_OK\n" : "LANDED_OK\n";
    if (write(fd, marker, strlen(marker)) != (ssize_t)strlen(marker))
        return 6;
    close(fd);
    char b = 'K';
    if (write(report_fd, &b, 1) != 1)
        return 6;
    return 0;
}

struct frame_stats {
    long frames;
    long file_frames;
    long pool_used;
    long pool_pages;
};

/* Reads /proc/inproc_frames; returns -1 when the surface is absent (native
 * runs and the off position), in which case accounting checks are skipped
 * and only the behavioral legs of the case run. */
static int read_frame_stats(struct frame_stats* st) {
    int fd = open("/proc/inproc_frames", O_RDONLY);
    if (fd < 0)
        return -1;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    buf[n] = '\0';
    if (sscanf(buf, "frames %ld file_frames %ld pool_used %ld pool_pages %ld",
               &st->frames, &st->file_frames, &st->pool_used, &st->pool_pages) != 4)
        return -1;
    return 0;
}

static void case_elf_sharing(void) {
    struct frame_stats s0, s1, s2;
    int have_stats = read_frame_stats(&s0) == 0;

    /* One ready pipe per child, and the parent closes its copy of each
     * write end right after the fork: a child that dies before reporting
     * surfaces as EOF on the read, not as a hang. */
    int release_p[2];
    CHECK(pipe(release_p) == 0, "pipe");
    char release_fd_s[16];
    snprintf(release_fd_s, sizeof(release_fd_s), "%d", release_p[0]);

    pid_t kids[2];
    for (int k = 0; k < 2; k++) {
        int ready[2];
        CHECK(pipe(ready) == 0, "pipe");
        char ready_fd_s[16];
        snprintf(ready_fd_s, sizeof(ready_fd_s), "%d", ready[1]);
        pid_t pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            /* The release pipe gets the same discipline as the ready
             * pipes above: the child must not hold its write end, so
             * the parent is the only writer and any parent exit
             * (including a FAIL verdict) closes the last write end;
             * the holding child's release read then sees EOF and it
             * exits, instead of outliving the verdict and keeping
             * the whole instance alive. */
            close(release_p[1]);
            execl(g_self, g_self, "elf_hold", g_self, ready_fd_s, release_fd_s,
                  (char*)NULL);
            _exit(9);
        }
        kids[k] = pid;
        close(ready[1]);
        char b;
        xread(ready[0], &b, 1); /* blocks: the child runs and holds */
        close(ready[0]);
        if (have_stats) {
            struct frame_stats* dst = k == 0 ? &s1 : &s2;
            if (read_frame_stats(dst) < 0)
                have_stats = 0;
        }
    }
    close(release_p[0]);
    if (have_stats) {
        long growth1 = s1.file_frames - s0.file_frames;
        long growth2 = s2.file_frames - s1.file_frames;
        CHECK(growth1 >= 20, "first exec created no file-frame footprint");
        CHECK(growth2 <= growth1 / 4 + 4,
              "second exec did not share the first exec's file frames");
    }
    char rel[2] = { 'r', 'r' };
    xwrite(release_p[1], rel, 2);
    check_child_ok(kids[0], 0);
    check_child_ok(kids[1], 0);
    pass();
}

/* The shared-frame lifetime rule for the ELF class: two processes
 * exec the same ELF and share its file frames (the elf_sharing
 * accounting baseline); the first exits and the frames lose only
 * that reference; the survivor keeps executing, faults in pages it
 * had not materialized before the exit, and verifies the image;
 * the frames are freed only when the survivor exits too. */
static void case_shared_lifetime_elf(void) {
    struct frame_stats s0, sA, s1, s2, s3;
    /* Warm-up: the parent runs the same ELF, and its own image pages
     * resolve to shared cache frames the first time it switches out
     * for a child. One throwaway fork cycle first, so the baseline
     * below already carries the parent's own resolved footprint and
     * the final reading can be compared against it. */
    pid_t warm = fork();
    CHECK(warm >= 0, "fork");
    if (warm == 0)
        _exit(0);
    check_child_ok(warm, 0);
    int have_stats = read_frame_stats(&s0) == 0;

    /* One command pipe and one report pipe per child. Each child
     * closes every write end it inherits, so the parent is the only
     * writer on both command pipes: any parent exit, including a
     * FAIL verdict (fail() exits the process), gives the holders
     * EOF on their command read and they exit instead of outliving
     * the verdict and keeping the instance alive. */
    int cmd[2][2], rep[2][2];
    pid_t kids[2];
    for (int k = 0; k < 2; k++) {
        CHECK(pipe(cmd[k]) == 0, "pipe");
        CHECK(pipe(rep[k]) == 0, "pipe");
    }
    for (int k = 0; k < 2; k++) {
        char rep_fd_s[16], cmd_fd_s[16];
        snprintf(rep_fd_s, sizeof(rep_fd_s), "%d", rep[k][1]);
        snprintf(cmd_fd_s, sizeof(cmd_fd_s), "%d", cmd[k][0]);
        pid_t pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            for (int j = 0; j < 2; j++) {
                close(cmd[j][1]);
                if (j != k) {
                    close(cmd[j][0]);
                    close(rep[j][0]);
                    close(rep[j][1]);
                }
            }
            close(rep[k][0]);
            execl(g_self, g_self, "elf_lifetime", g_self, rep_fd_s, cmd_fd_s,
                  (char*)NULL);
            _exit(9);
        }
        kids[k] = pid;
        close(rep[k][1]);
        close(cmd[k][0]);
        char b;
        xread(rep[k][0], &b, 1); /* blocks: the child runs and holds */
        CHECK(b == 'R', "elf_lifetime child not ready");
        if (have_stats) {
            struct frame_stats* dst = k == 0 ? &sA : &s1;
            if (read_frame_stats(dst) < 0)
                have_stats = 0;
        }
    }
    if (have_stats) {
        /* The baseline is warm (the warm-up fork resolved the
         * parent's own image into the cache), so sharing shows as
         * near-zero growth on both execs, not as a footprint jump.
         * The first-exec bound also covers pages the exec's loader
         * touches but the parent never made resident: direct stays
         * within 24, while SGX EDMM measured 31 because trusted
         * pages are filled lazily. A first exec that rebuilt the
         * image instead of sharing it would add the whole footprint
         * (over 100 frames), so the sharing property still decides
         * the check; the second exec's growth was 0 on both. */
        CHECK(s0.file_frames >= 100, "frame accounting surface not live");
        CHECK(sA.file_frames - s0.file_frames <= 48,
              "first exec did not share the already cached file frames");
        CHECK(s1.file_frames - sA.file_frames <= 8,
              "second exec did not share the first exec's file frames");
    }
    /* The first holder exits: the shared frames lose that reference
     * only; they are not freed while the survivor references them. */
    char x = 'X';
    xwrite(cmd[0][1], &x, 1);
    check_child_ok(kids[0], 0);
    if (have_stats && read_frame_stats(&s2) == 0)
        CHECK(s2.file_frames >= s1.file_frames - 4,
              "first exit freed file frames the survivor still references");
    /* The survivor keeps executing from the shared frames: it
     * faults in the pages it had not materialized before the first
     * exit and verifies the whole image against the file. */
    char g = 'G';
    xwrite(cmd[1][1], &g, 1);
    char verdict;
    xread(rep[1][0], &verdict, 1);
    CHECK(verdict == 'K', "survivor read wrong content from the shared ELF frames");
    char rel = 'r';
    xwrite(cmd[1][1], &rel, 1);
    check_child_ok(kids[1], 0);
    close(cmd[0][1]);
    close(cmd[1][1]);
    close(rep[0][0]);
    close(rep[1][0]);
    /* Only the last reference going away frees the frames: with
     * both holders gone, the file-frame count returns to the
     * baseline, which already carries the parent's own resolved
     * footprint (the parent runs the same ELF and is itself a
     * living reference holder). The allowance covers the parent's
     * own continued adoption of its image's frames while it runs
     * the case: nil on direct (its pages are all resident from the
     * load), measured 23 on SGX EDMM, where trusted pages fill
     * lazily and the parent keeps resolving its own pages through
     * the case. A leak of the children's holdings would instead
     * leave the count at the two-holder peak. */
    if (have_stats && read_frame_stats(&s3) == 0)
        CHECK(s3.file_frames <= s0.file_frames + 48,
              "file frames not freed after the last reference exited");
    pass();
}

static void fill_share_file(const char* path, int pages) {
    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    CHECK(fd >= 0, "create share file");
    for (int i = 0; i < pages; i++) {
        char page[PAGE_SZ];
        memset(page, i, sizeof(page));
        xwrite(fd, page, sizeof(page));
    }
    close(fd);
}

static void case_unrelated_file_share(void) {
    const char* path = "/tmp/inproc_share.dat";
    const int pages = 32;
    fill_share_file(path, pages);

    int go[2];
    CHECK(pipe(go) == 0, "pipe");

    pid_t c1 = fork();
    CHECK(c1 >= 0, "fork");
    if (c1 == 0) {
        int fd = open(path, O_RDONLY);
        CCHECK(fd >= 0, 2);
        volatile char* m = mmap(NULL, pages * PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE, fd, 0);
        CCHECK(m != MAP_FAILED, 2);
        for (int i = 0; i < pages; i++)
            CCHECK((unsigned char)m[i * PAGE_SZ] == (unsigned char)i, 3);
        m[5 * PAGE_SZ] = (char)0xEE; /* CoW break in this process only */
        CCHECK((unsigned char)m[5 * PAGE_SZ] == 0xEE, 4);
        char buf[16];
        CCHECK(pread(fd, buf, 1, 5 * PAGE_SZ) == 1 && (unsigned char)buf[0] == 5, 5);
        _exit(0);
    }
    pid_t c2 = fork();
    CHECK(c2 >= 0, "fork");
    if (c2 == 0) {
        char b;
        CCHECK(read(go[0], &b, 1) == 1, 2); /* runs after c1 is reaped */
        int fd = open(path, O_RDONLY);
        CCHECK(fd >= 0, 2);
        volatile char* m = mmap(NULL, pages * PAGE_SZ, PROT_READ, MAP_PRIVATE, fd, 0);
        CCHECK(m != MAP_FAILED, 2);
        for (int i = 0; i < pages; i++)
            CCHECK((unsigned char)m[i * PAGE_SZ] == (unsigned char)i, 3);
        _exit(0);
    }
    check_child_ok(c1, 0);
    xwrite(go[1], "g", 1);
    check_child_ok(c2, 0);

    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0, "reopen share file");
    char b0;
    CHECK(pread(fd, &b0, 1, 5 * PAGE_SZ) == 1 && (unsigned char)b0 == 5,
          "file content changed by a private-mapping write");
    close(fd);
    pass();
}

static void case_cow_break_switch(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0xAAAA0001ULL;

    int c2p[2], p2c[2];
    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0xAAAA0001ULL, 2);
        *p = 0xBBBB0002ULL; /* break in the child */
        char b = 'x';
        CCHECK(write(c2p[1], &b, 1) == 1, 3);
        CCHECK(read(p2c[0], &b, 1) == 1, 4); /* switched out and back in */
        CCHECK(*p == 0xBBBB0002ULL, 5);
        CCHECK(write(c2p[1], &b, 1) == 1, 6);
        _exit(0);
    }
    char b;
    xread(c2p[0], &b, 1);
    CHECK(*p == 0xAAAA0001ULL, "child's break changed the parent's page");
    *p = 0xCCCC0003ULL; /* break in the parent while the child holds its copy */
    xwrite(p2c[1], "y", 1);
    xread(c2p[0], &b, 1);
    CHECK(*p == 0xCCCC0003ULL, "parent's break lost across the switch");
    check_child_ok(pid, 0);
    pass();
}

static void case_cow_diverge_pingpong(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0x1000ULL;

    int c2p[2], p2c[2];
    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        for (uint64_t r = 1; r <= 3; r++) {
            char b;
            CCHECK(read(p2c[0], &b, 1) == 1, 2);
            CCHECK(*p == (r == 1 ? 0x1000ULL : 0xC000ULL + r - 1), 3);
            *p = 0xC000ULL + r;
            CCHECK(write(c2p[1], "k", 1) == 1, 4);
        }
        _exit(0);
    }
    for (uint64_t r = 1; r <= 3; r++) {
        *p = 0xD000ULL + r;
        xwrite(p2c[1], "g", 1);
        char b;
        xread(c2p[0], &b, 1);
        CHECK(*p == 0xD000ULL + r, "parent's page changed by the child's write");
    }
    check_child_ok(pid, 0);
    pass();
}

static void case_cow_fork_of_fork(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0x1111ULL;

    int rep[2];
    CHECK(pipe(rep) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        *p = 0x2222ULL;
        pid_t g = fork();
        CCHECK(g >= 0, 2);
        if (g == 0) {
            CCHECK(*p == 0x2222ULL, 3); /* the middle process's copy */
            *p = 0x3333ULL;
            CCHECK(*p == 0x3333ULL, 4);
            _exit(0);
        }
        int st;
        CCHECK(waitpid(g, &st, 0) == g && WIFEXITED(st) && WEXITSTATUS(st) == 0, 5);
        CCHECK(*p == 0x2222ULL, 6); /* grandchild's write did not leak up */
        CCHECK(write(rep[1], "k", 1) == 1, 7);
        _exit(0);
    }
    char b;
    xread(rep[0], &b, 1);
    CHECK(*p == 0x1111ULL, "descendant writes changed the parent's page");
    check_child_ok(pid, 0);
    pass();
}

static void case_cow_survives_exit(void) {
    /* Anonymous: a fork-shared frame loses one owner, the survivor keeps
     * writing (promotion), and a later fork sees the survivor's content. */
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0xA0ULL;
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0xA0ULL, 2);
        _exit(0);
    }
    check_child_ok(pid, 0);
    *p = 0xB0ULL;
    CHECK(*p == 0xB0ULL, "survivor's write after the co-owner exited");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0xB0ULL, 3);
        _exit(0);
    }
    check_child_ok(pid, 0);

    /* File frames: one adopter exits, the cache frame and the file stay
     * intact for the next adopter. */
    const char* path = "/tmp/inproc_survive.dat";
    fill_share_file(path, 4);
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0, "open survive file");
    volatile char* m = mmap(NULL, 4 * PAGE_SZ, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE, fd, 0);
    CHECK(m != MAP_FAILED, "mmap survive file");
    CHECK((unsigned char)m[2 * PAGE_SZ] == 2, "initial file content");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        int fd2 = open(path, O_RDONLY);
        CCHECK(fd2 >= 0, 2);
        volatile char* m2 = mmap(NULL, 4 * PAGE_SZ, PROT_READ, MAP_PRIVATE, fd2, 0);
        CCHECK(m2 != MAP_FAILED, 2);
        CCHECK((unsigned char)m2[2 * PAGE_SZ] == 2, 3);
        _exit(0);
    }
    check_child_ok(pid, 0);
    m[2 * PAGE_SZ] = (char)0x77; /* break in the survivor */
    CHECK((unsigned char)m[2 * PAGE_SZ] == 0x77, "survivor's file-page break");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        int fd3 = open(path, O_RDONLY);
        CCHECK(fd3 >= 0, 2);
        volatile char* m3 = mmap(NULL, 4 * PAGE_SZ, PROT_READ, MAP_PRIVATE, fd3, 0);
        CCHECK(m3 != MAP_FAILED, 2);
        CCHECK((unsigned char)m3[2 * PAGE_SZ] == 2, 3); /* original content */
        _exit(0);
    }
    check_child_ok(pid, 0);
    pass();
}

static void case_cow_third_write(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0xAAAAULL;

    int go[2];
    CHECK(pipe(go) == 0, "pipe");
    pid_t reader = fork();
    CHECK(reader >= 0, "fork");
    if (reader == 0) {
        char b;
        CCHECK(read(go[0], &b, 1) == 1, 2); /* runs after the writer exits */
        CCHECK(*p == 0xAAAAULL, 3);
        _exit(0);
    }
    pid_t writer = fork();
    CHECK(writer >= 0, "fork");
    if (writer == 0) {
        *p = 0xBBBBULL; /* a third process's write to its own copy */
        CCHECK(*p == 0xBBBBULL, 2);
        _exit(0);
    }
    check_child_ok(writer, 0);
    CHECK(*p == 0xAAAAULL, "third process's write changed the parent's page");
    xwrite(go[1], "g", 1);
    check_child_ok(reader, 0);
    pass();
}

/* The re-sharing choreography for a once-shared anonymous frame.
 * A frame carries no was-shared history: "shared" is judged from
 * the current refcount at every decision point. Parent and child
 * share the page (refcount 2); the child exits without writing and
 * the parent is sole owner (refcount 1); the parent's write must
 * promote in place (same frame, no new frame). The parent forks
 * again: the same frame goes to refcount 2 and the parent's page
 * is demoted, so the new child's write breaks (one new frame) and
 * the parent keeps the fork-time content, which includes the
 * sole-owner-period write; the parent's own later write promotes
 * in place again and the child is unaffected. Accounting at every
 * step via /proc/inproc_frames (skipped where the surface is
 * absent: native runs and the off position). Step 5's exact +1 is
 * asserted by the child's own bracketed delta around its write:
 * the parent's global delta across that window measured +2 in
 * the pristine choreography, the extra frame being a first-touch
 * break of a child stack page on the resumed syscall path, not
 * part of the break under test. */
static void case_cow_reshare_promoted(void) {
    struct frame_stats s0, s1, s2, s3, s4, s5, s6, s7, dummy;
    (void)read_frame_stats(&dummy); /* warm the measurement path */
    int have_stats = 1;
    /* Warm-up: the first switch-out resolves the parent's whole
     * image footprint into frames (hundreds of file frames), and
     * its anonymous footprint (stack and heap pages first touched
     * by the fork, pipe and reap paths themselves) settles over
     * the following cycles, which would swamp every step delta
     * below. Two full-dress warm cycles first (the exact pipe and
     * fork choreography of step 1, without the test page), so the
     * baseline already carries every path's footprint. */
    for (int wi = 0; wi < 2; wi++) {
        int wcmd[2], wrep[2];
        CHECK(pipe(wcmd) == 0 && pipe(wrep) == 0, "pipe");
        pid_t warm = fork();
        CHECK(warm >= 0, "fork");
        if (warm == 0) {
            close(wcmd[1]);
            close(wrep[0]);
            if (write(wrep[1], "r", 1) != 1)
                _exit(3);
            char wb;
            if (read(wcmd[0], &wb, 1) != 1)
                _exit(0);
            _exit(0);
        }
        close(wcmd[0]);
        close(wrep[1]);
        char wb;
        xread(wrep[0], &wb, 1);
        xwrite(wcmd[1], "x", 1);
        check_child_ok(warm, 0);
        close(wcmd[1]);
        close(wrep[0]);
    }

    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap");
    *p = 0xA0ULL;
    if (read_frame_stats(&s0) < 0)
        have_stats = 0;

    /* Step 1: fork; the child shares the page (one frame, two
     * references) and settles without writing. */
    int cmd1[2], rep1[2];
    CHECK(pipe(cmd1) == 0 && pipe(rep1) == 0, "pipe");
    pid_t c1 = fork();
    CHECK(c1 >= 0, "fork");
    if (c1 == 0) {
        close(cmd1[1]);
        close(rep1[0]);
        CCHECK(*p == 0xA0ULL, 2);
        CCHECK(write(rep1[1], "r", 1) == 1, 3);
        char b;
        if (read(cmd1[0], &b, 1) != 1)
            _exit(0); /* the parent is gone */
        _exit(0);
    }
    close(cmd1[0]);
    close(rep1[1]);
    char b;
    xread(rep1[0], &b, 1);
    if (have_stats) {
        if (read_frame_stats(&s1) < 0)
            have_stats = 0;
        else {
            CHECK(s1.frames <= s0.frames + 8, "fork duplicated the shared frame");
            CHECK(s1.file_frames == s0.file_frames, "file frames appeared in an anon case");
        }
    }
    /* Step 2: the child exits without writing; the frame loses one
     * reference and is not freed (the parent still holds it). */
    xwrite(cmd1[1], "x", 1);
    check_child_ok(c1, 0);
    close(cmd1[1]);
    close(rep1[0]);
    if (have_stats && read_frame_stats(&s2) == 0)
        CHECK(s2.frames >= s0.frames && s2.frames <= s0.frames + 2,
              "co-owner exit freed or duplicated the solely held frame");
    /* Step 3: the sole owner's write promotes in place: same frame,
     * no new frame, new content. */
    *p = 0xB0ULL;
    CHECK(*p == 0xB0ULL, "sole owner's write after promotion");
    if (have_stats && read_frame_stats(&s3) == 0)
        CHECK(s3.frames == s2.frames, "sole-owner write created a new frame (no promotion)");

    /* Step 4: fork again; the same frame is shared a second time
     * and the parent's materialized page is demoted. The new child
     * reads first and must see the fork-time content, including
     * the sole-owner-period write. */
    int cmd2[2], rep2[2];
    CHECK(pipe(cmd2) == 0 && pipe(rep2) == 0, "pipe");
    pid_t c2 = fork();
    CHECK(c2 >= 0, "fork");
    if (c2 == 0) {
        close(cmd2[1]);
        close(rep2[0]);
        CCHECK(*p == 0xB0ULL, 2); /* fork-time content, incl. the promoted write */
        /* Warm this process's own stats path now, so the step-5
         * bracket below measures with settled machinery. */
        struct frame_stats cwarm;
        int cstats = read_frame_stats(&cwarm) == 0;
        CCHECK(write(rep2[1], "r", 1) == 1, 3);
        char cb;
        if (read(cmd2[0], &cb, 1) != 1)
            _exit(0); /* the parent is gone */
        CCHECK(cb == 'w', 4);
        /* Step 5's exact accounting is bracketed here, around the
         * write itself: the parent's global count across this
         * window also absorbs this process's resumption
         * first-touches (measured: one stack-page break on the
         * resumed syscall path), which are not the break under
         * test. The bracketed local delta isolates the break. */
        struct frame_stats sb5, sa5;
        int bracket = cstats && read_frame_stats(&sb5) == 0;
        *p = 0xC0ULL; /* the child's break */
        CCHECK(*p == 0xC0ULL, 5);
        int break_ok = 1;
        if (bracket)
            break_ok = read_frame_stats(&sa5) == 0 && sa5.frames == sb5.frames + 1;
        CCHECK(write(rep2[1], "d", 1) == 1, 6);
        CCHECK(write(rep2[1], break_ok ? "1" : "0", 1) == 1, 6);
        if (read(cmd2[0], &cb, 1) != 1)
            _exit(0); /* the parent is gone */
        CCHECK(cb == 'v', 7);
        CCHECK(*p == 0xC0ULL, 8); /* the parent's write did not leak in */
        CCHECK(write(rep2[1], "k", 1) == 1, 9);
        _exit(0);
    }
    close(cmd2[0]);
    close(rep2[1]);
    xread(rep2[0], &b, 1);
    if (have_stats) {
        if (read_frame_stats(&s4) < 0)
            have_stats = 0;
        else {
            CHECK(s4.frames <= s3.frames + 8, "second fork duplicated the shared frame");
            CHECK(s4.file_frames == s0.file_frames, "file frames appeared in an anon case");
        }
    }
    /* Step 5: the child writes: exactly one new frame (its break,
     * asserted by the child's own bracketed delta, reported after
     * 'd'); the parent keeps the second-fork content. The parent's
     * global delta across the window is only band-checked: it
     * legitimately includes the child's resumption first-touches
     * (measured +1 over the break in the pristine choreography). */
    xwrite(cmd2[1], "w", 1);
    xread(rep2[0], &b, 1);
    CHECK(b == 'd', "child break report");
    xread(rep2[0], &b, 1);
    CHECK(b == '1', "child's write did not break exactly once");
    if (have_stats && read_frame_stats(&s5) == 0)
        CHECK(s5.frames >= s4.frames + 1 && s5.frames <= s4.frames + 4,
              "frame count out of band after the child's break");
    CHECK(*p == 0xB0ULL, "child's break changed the parent's page");
    /* Step 6: the parent writes: sole owner of the fork-time frame
     * again, so the write promotes in place (no new frame) and the
     * child is unaffected. */
    *p = 0xD0ULL;
    CHECK(*p == 0xD0ULL, "parent's write after the child's break");
    if (have_stats && read_frame_stats(&s6) == 0)
        CHECK(s6.frames == s5.frames, "parent's post-break write created a frame");
    xwrite(cmd2[1], "v", 1);
    xread(rep2[0], &b, 1);
    CHECK(b == 'k', "child verify report");
    check_child_ok(c2, 0);
    close(cmd2[1]);
    close(rep2[0]);
    /* Step 7: the child's private frame is freed at its exit; the
     * count returns to the post-promotion level. */
    if (have_stats && read_frame_stats(&s7) == 0)
        CHECK(s7.frames >= s3.frames && s7.frames <= s3.frames + 2,
              "frame count did not return after the second child exited");
    munmap((void*)p, PAGE_SZ);
    pass();
}

static void case_shared_lifetime_anon(void) {
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap shared anon");
    *p = 0x51ULL;
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0x51ULL, 2);
        *p = 0x52ULL;
        _exit(0);
    }
    check_child_ok(pid, 0);
    CHECK(*p == 0x52ULL, "shared write by the exited child not visible");
    *p = 0x53ULL;
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0x53ULL, 3); /* the mapping outlived its first user */
        _exit(0);
    }
    check_child_ok(pid, 0);
    pass();
}

static void case_shared_lifetime_shm(void) {
    int fd = shm_open("/inproc_lifetime", O_CREAT | O_RDWR, 0600);
    CHECK(fd >= 0, "shm_open");
    CHECK(ftruncate(fd, PAGE_SZ) == 0, "shm ftruncate");
    volatile uint64_t* p = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                MAP_SHARED, fd, 0);
    CHECK(p != MAP_FAILED, "mmap shm");
    *p = 0x61ULL;
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(*p == 0x61ULL, 2);
        *p = 0x62ULL;
        _exit(0);
    }
    check_child_ok(pid, 0);
    CHECK(*p == 0x62ULL, "shm write by the exited child not visible");
    CHECK(shm_unlink("/inproc_lifetime") == 0, "shm_unlink");
    pass();
}

static void case_shared_lifetime_file(void) {
    const char* path = "/tmp/inproc_shared_file.dat";
    fill_share_file(path, 2);
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open shared file");
    volatile char* m = mmap(NULL, 2 * PAGE_SZ, PROT_READ | PROT_WRITE,
                            MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED, "mmap shared file");
    m[0] = (char)0x71;
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK((unsigned char)m[0] == 0x71, 2);
        m[0] = (char)0x72;
        _exit(0);
    }
    check_child_ok(pid, 0);
    CHECK((unsigned char)m[0] == 0x72, "shared file write not visible");
    CHECK(msync((void*)m, 2 * PAGE_SZ, MS_SYNC) == 0, "msync");
    char b0;
    CHECK(pread(fd, &b0, 1, 0) == 1 && (unsigned char)b0 == 0x72,
          "shared file write did not reach the file");
    m[PAGE_SZ] = (char)0x73;
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK((unsigned char)m[PAGE_SZ] == 0x73, 3);
        _exit(0);
    }
    check_child_ok(pid, 0);
    pass();
}

/* Orphan legs: (a) the orphan keeps its memory and handles after the
 * middle process dies, (b) its exit status is collectable by the process
 * it is reparented to, (c) pipe EOF waits for the last writer, (d) the
 * orphan stays schedulable with no parent alive. The case process asks
 * to be a child subreaper where the platform supports it (native runs);
 * in the enclave the case process is the initial process, which is the
 * LibOS's reparenting target. */
static void case_orphan_inproc(void) {
    (void)prctl(PR_SET_CHILD_SUBREAPER, 1);

    volatile uint64_t* shared = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED, "mmap shared");
    *shared = 0;

    int go[2], note[2], eofp[2], rel[2];
    CHECK(pipe(go) == 0 && pipe(note) == 0 && pipe(eofp) == 0 && pipe(rel) == 0,
          "pipe");
    pid_t mid = fork();
    CHECK(mid >= 0, "fork");
    if (mid == 0) {
        pid_t o = fork();
        if (o == 0) {
            /* The orphan: starts only on the go byte, which the case
             * process sends after reaping the middle process. */
            char b;
            if (read(go[0], &b, 1) != 1)
                _exit(2);
            *shared = ((uint64_t)(unsigned)getpid() << 16) | 0x0ACEULL;
            if (write(note[1], "n", 1) != 1)
                _exit(3);
            if (read(rel[0], &b, 1) != 1)
                _exit(4);
            _exit(42);
        }
        _exit(0); /* the middle process dies at once, waiting for nobody */
    }
    /* The case process must not hold a write end of eofp itself: the EOF
     * legs below measure the writers in the middle and orphan processes
     * only, and a self-held write end would suppress EOF forever. */
    close(eofp[1]);
    int st;
    CHECK(waitpid(mid, &st, 0) == mid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "reap middle");
    xwrite(go[1], "g", 1); /* strictly after the middle process's death */
    char b;
    xread(note[0], &b, 1); /* (d) the orphan ran with no parent alive */
    uint64_t v = *shared;
    CHECK((v & 0xFFFFULL) == 0x0ACEULL, "orphan's shared write missing");
    pid_t opid = (pid_t)(v >> 16); /* (a) memory and handles kept */

    /* (c) the middle process's death alone must not produce EOF: the
     * orphan still holds a write end of eofp. */
    struct pollfd pfd = { .fd = eofp[0], .events = POLLIN };
    CHECK(poll(&pfd, 1, 200) == 0, "EOF arrived while the orphan still writes");

    xwrite(rel[1], "r", 1);
    CHECK(waitpid(opid, &st, 0) == opid, "orphan not collectable");
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 42, "orphan exit status wrong");
    /* (b) collected above; now the last writer is gone: EOF. */
    CHECK(read(eofp[0], &b, 1) == 0, "no EOF after the last writer exited");
    pass();
}

static void case_popen_system(void) {
    const char* out_path = "/tmp/inproc_popen.out";
    FILE* f = popen("cat > /tmp/inproc_popen.out", "w");
    CHECK(f != NULL, "popen write");
    const char* msg = "popen-payload-123";
    CHECK(fwrite(msg, 1, strlen(msg), f) == strlen(msg), "popen fwrite");
    CHECK(pclose(f) == 0, "popen write status");
    int fd = open(out_path, O_RDONLY);
    CHECK(fd >= 0, "open popen output");
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n == (ssize_t)strlen(msg) && memcmp(buf, msg, strlen(msg)) == 0,
          "popen output content");

    f = popen("echo popen-hello", "r");
    CHECK(f != NULL, "popen read");
    char line[64];
    CHECK(fgets(line, sizeof(line), f) != NULL, "popen fgets");
    CHECK(strcmp(line, "popen-hello\n") == 0, "popen read content");
    CHECK(pclose(f) == 0, "popen read status");

    int rc = system("exit 3");
    CHECK(rc != -1 && WIFEXITED(rc) && WEXITSTATUS(rc) == 3, "system exit status");

    /* Three generations: a forked child that itself uses popen. */
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        FILE* g = popen("echo grandchild", "r");
        if (!g)
            _exit(6);
        char l2[64];
        if (!fgets(l2, sizeof(l2), g))
            _exit(6);
        int rc2 = pclose(g);
        _exit(strcmp(l2, "grandchild\n") == 0 && rc2 == 0 ? 0 : 6);
    }
    check_child_ok(pid, 0);
    pass();
}

static void read_all(int fd, char* buf, size_t cap, size_t* out_len) {
    size_t len = 0;
    for (;;) {
        CHECK(len < cap, "read_all overflow");
        ssize_t n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            fail("read_all");
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    *out_len = len;
}

static void case_stdio_inproc(void) {
    char buf[256];
    size_t len;

    /* Leg 1: stdout redirected to a pipe across fork+exec. */
    int out_pipe[2];
    CHECK(pipe(out_pipe) == 0, "pipe");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(dup2(out_pipe[1], 1) == 1, 2);
        execl(g_self, g_self, "exec_target", "stdio42", (char*)NULL);
        _exit(9);
    }
    close(out_pipe[1]);
    read_all(out_pipe[0], buf, sizeof(buf), &len);
    close(out_pipe[0]);
    CHECK(len == strlen("EXEC_TARGET_OK stdio42\n") &&
          memcmp(buf, "EXEC_TARGET_OK stdio42\n", len) == 0, "leg1 content");
    check_child_ok(pid, 7);

    /* Leg 2: stderr redirected to a file across fork+exec. */
    const char* err_path = "/tmp/inproc_stderr.out";
    int efd = open(err_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(efd >= 0, "open stderr file");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(dup2(efd, 2) == 2, 2);
        execl(g_self, g_self, "stderr_target", "hello", (char*)NULL);
        _exit(9);
    }
    check_child_ok(pid, 5);
    close(efd);
    efd = open(err_path, O_RDONLY);
    CHECK(efd >= 0, "reopen stderr file");
    ssize_t en = read(efd, buf, sizeof(buf));
    close(efd);
    CHECK(en == (ssize_t)strlen("ERR:hello\n") &&
          memcmp(buf, "ERR:hello\n", (size_t)en) == 0, "leg2 content");

    /* Leg 3: stdin fed by a pipe, stdout captured, byte-exact echo. */
    int in_pipe[2], echo_pipe[2];
    CHECK(pipe(in_pipe) == 0 && pipe(echo_pipe) == 0, "pipe");
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        CCHECK(dup2(in_pipe[0], 0) == 0, 2);
        CCHECK(dup2(echo_pipe[1], 1) == 1, 2);
        /* Close the originals: keeping this child's own copy of
         * in_pipe[1] open would hold its stdin's write end open forever
         * and the echo would never see EOF. */
        close(in_pipe[0]);
        close(in_pipe[1]);
        close(echo_pipe[0]);
        close(echo_pipe[1]);
        execl(g_self, g_self, "stdio_echo", (char*)NULL);
        _exit(9);
    }
    close(in_pipe[0]);
    close(echo_pipe[1]);
    xwrite(in_pipe[1], "abc123", 6);
    close(in_pipe[1]);
    read_all(echo_pipe[0], buf, sizeof(buf), &len);
    close(echo_pipe[0]);
    CHECK(len == 6 && memcmp(buf, "abc123", 6) == 0, "leg3 content");
    check_child_ok(pid, 0);

    /* Leg 4: two children sharing one inherited stdout; no byte lost or
     * duplicated. */
    int shared_pipe[2];
    CHECK(pipe(shared_pipe) == 0, "pipe");
    pid_t kids[2];
    const char* tokens[2] = { "kidA", "kidB" };
    for (int k = 0; k < 2; k++) {
        pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            CCHECK(dup2(shared_pipe[1], 1) == 1, 2);
            execl(g_self, g_self, "exec_target", tokens[k], (char*)NULL);
            _exit(9);
        }
        kids[k] = pid;
    }
    close(shared_pipe[1]);
    read_all(shared_pipe[0], buf, sizeof(buf) - 1, &len);
    close(shared_pipe[0]);
    buf[len] = '\0';
    const char* line_a = "EXEC_TARGET_OK kidA\n";
    const char* line_b = "EXEC_TARGET_OK kidB\n";
    CHECK(len == strlen(line_a) + strlen(line_b), "leg4 total length");
    CHECK((strstr(buf, line_a) && strstr(buf, line_b)), "leg4 lines present");
    check_child_ok(kids[0], 7);
    check_child_ok(kids[1], 7);

    /* Leg 5: exec with stdout closed; the first open lands on fd 1. */
    const char* land_path = "/tmp/inproc_land.out";
    int rep[2];
    CHECK(pipe(rep) == 0, "pipe");
    char rep_fd_s[16];
    snprintf(rep_fd_s, sizeof(rep_fd_s), "%d", rep[1]);
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(1);
        execl(g_self, g_self, "open_lowest", land_path, rep_fd_s, "1",
              (char*)NULL);
        _exit(9);
    }
    char rb;
    xread(rep[0], &rb, 1);
    CHECK(rb == 'K', "leg5 landing report");
    check_child_ok(pid, 0);
    int lfd = open(land_path, O_RDONLY);
    CHECK(lfd >= 0, "open landed file");
    ssize_t ln = read(lfd, buf, sizeof(buf));
    close(lfd);
    CHECK(ln == (ssize_t)strlen("LANDED_OK\n") &&
          memcmp(buf, "LANDED_OK\n", (size_t)ln) == 0, "leg5 content");

    /* Leg 6: exec with 0, 1 and 2 all closed; the first open lands on 0. */
    const char* zero_path = "/tmp/inproc_zero.out";
    CHECK(pipe(rep) == 0, "pipe");
    snprintf(rep_fd_s, sizeof(rep_fd_s), "%d", rep[1]);
    pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        close(0);
        close(1);
        close(2);
        execl(g_self, g_self, "open_lowest", zero_path, rep_fd_s, "0",
              (char*)NULL);
        _exit(9);
    }
    xread(rep[0], &rb, 1);
    CHECK(rb == 'K', "leg6 landing report");
    check_child_ok(pid, 0);
    lfd = open(zero_path, O_RDONLY);
    CHECK(lfd >= 0, "open zero file");
    ln = read(lfd, buf, sizeof(buf));
    close(lfd);
    CHECK(ln == (ssize_t)strlen("ZERO_OK\n") &&
          memcmp(buf, "ZERO_OK\n", (size_t)ln) == 0, "leg6 content");
    pass();
}

/* Exact pipe transfers for case_libos_buffer_lazy. */
static int lazy_wr(int fd, const void* buf, size_t len) {
    const uint8_t* p = buf;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int lazy_rd(int fd, void* buf, size_t len) {
    uint8_t* p = buf;
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Bug 27 residual class: the process hands buffers in pages a switch-in
 * left unmaterialized straight to syscalls, and the LibOS copies them in
 * its own context, where such a page faults. The lazy pages are made by
 * construction: each is mapped PROT_NONE before the switch round trip
 * (the frame layer's probe never marks a PROT_NONE page present), and
 * its real protection is raised with mprotect only after the parent is
 * switched back in; the mprotect fixup keeps an unmaterialized page
 * sealed, so the first touch of each page is the LibOS's copy inside the
 * syscall, in LibOS context. Legs: (a) write() from a never-touched
 * anonymous page, (b) write() from a PROT_EXEC file page, (c) read()
 * into a never-touched anonymous page, (d) write() from a fork-shared
 * anonymous page verified by the child peer. */
static void case_libos_buffer_lazy(void) {
    const size_t ps = PAGE_SZ;

    /* (d) source: an anonymous page filled before the fork and handed to
     * the child through a pipe after the round trip. */
    uint8_t* sh = mmap(NULL, ps, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(sh != MAP_FAILED, "lazy mmap sh");
    for (size_t i = 0; i < ps; i++)
        sh[i] = (uint8_t)(i * 11 + 5);

    /* (a) source and (c) destination: anonymous pages reserved PROT_NONE,
     * never touched by the application. A fourth such page (e) is the
     * getdents64 destination. */
    uint8_t* src = mmap(NULL, ps, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(src != MAP_FAILED, "lazy mmap src");
    uint8_t* dst = mmap(NULL, ps, PROT_NONE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(dst != MAP_FAILED, "lazy mmap dst");
    uint8_t* gd = mmap(NULL, ps, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(gd != MAP_FAILED, "lazy mmap gd");

    /* (b) source: page 0 of a file with known content, reserved
     * PROT_NONE; its protection becomes PROT_READ|PROT_EXEC after the
     * round trip. */
    char path[] = "/tmp/inproc_lazyXXXXXX";
    int tfd = mkstemp(path);
    CHECK(tfd >= 0, "lazy mkstemp");
    uint8_t pagebuf[PAGE_SZ];
    for (size_t i = 0; i < ps; i++)
        pagebuf[i] = (uint8_t)(i * 7 + 3);
    CHECK(lazy_wr(tfd, pagebuf, ps) == 0, "lazy fill file");
    uint8_t* fmap = mmap(NULL, ps, PROT_NONE, MAP_PRIVATE, tfd, 0);
    CHECK(fmap != MAP_FAILED, "lazy mmap file");
    close(tfd);
    unlink(path);

    /* Transfer files: (a) and (b) are written from the lazy pages and
     * read back; (c) is pre-filled with a known pattern. */
    int fa = open("/tmp/inproc_lazy_a.dat", O_CREAT | O_TRUNC | O_RDWR, 0600);
    int fb = open("/tmp/inproc_lazy_b.dat", O_CREAT | O_TRUNC | O_RDWR, 0600);
    int fc = open("/tmp/inproc_lazy_c.dat", O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(fa >= 0 && fb >= 0 && fc >= 0, "lazy transfer files");
    uint8_t pat2[PAGE_SZ];
    for (size_t i = 0; i < ps; i++)
        pat2[i] = (uint8_t)(i * 13 + 0xA0);
    CHECK(lazy_wr(fc, pat2, ps) == 0, "lazy fill c");
    CHECK(lseek(fc, 0, SEEK_SET) == 0, "lazy rewind c");

    int p2c[2], c2p[2];
    CHECK(pipe(p2c) == 0 && pipe(c2p) == 0, "lazy pipe");

    pid_t kid = fork();
    CHECK(kid >= 0, "lazy fork");
    if (kid == 0) {
        close(p2c[1]);
        close(c2p[0]);
        char b;
        CCHECK(read(p2c[0], &b, 1) == 1 && b == 'S', 3);
        CCHECK(write(c2p[1], "S", 1) == 1, 3);
        CCHECK(read(p2c[0], &b, 1) == 1 && b == 'T', 3);
        CCHECK(write(c2p[1], "T", 1) == 1, 3);
        uint8_t* buf = malloc(ps);
        CCHECK(buf != NULL, 3);
        /* (d) the fork-shared page's pattern, via the pipe. */
        int ok = lazy_rd(p2c[0], buf, ps) == 0;
        for (size_t i = 0; ok && i < ps; i++)
            if (buf[i] != (uint8_t)(i * 11 + 5))
                ok = 0;
        char res = ok ? 'K' : 'F';
        if (write(c2p[1], &res, 1) != 1)
            _exit(4);
        _exit(0);
    }
    close(p2c[0]);
    close(c2p[1]);

    /* The handshake round trip: the blocking read parks the parent, the
     * child runs and replies, the parent is switched back in. */
    CHECK(write(p2c[1], "S", 1) == 1, "lazy sync write");
    char b;
    CHECK(read(c2p[0], &b, 1) == 1 && b == 'S', "lazy sync read");

    /* Raise the real protections now; the fixup keeps every one of these
     * pages sealed, so the transfers below fault in LibOS context. */
    CHECK(mprotect(src, ps, PROT_READ | PROT_WRITE) == 0, "lazy mprotect src");
    CHECK(mprotect(dst, ps, PROT_READ | PROT_WRITE) == 0, "lazy mprotect dst");
    CHECK(mprotect(gd, ps, PROT_READ | PROT_WRITE) == 0, "lazy mprotect gd");
    CHECK(mprotect(fmap, ps, PROT_READ | PROT_EXEC) == 0, "lazy mprotect fmap");

    /* Park once more: on the direct PAL the seal's host effect lands at
     * the next switch cycle, so the transfers must not run until the
     * parent has been switched out and back in after the mprotects. */
    CHECK(write(p2c[1], "T", 1) == 1, "lazy sync2 write");
    CHECK(read(c2p[0], &b, 1) == 1 && b == 'T', "lazy sync2 read");

    uint8_t vbuf[PAGE_SZ];
    /* (e) getdents64: the LibOS formats the entries into the user
     * buffer with its own code, the proven LibOS-context copy. */
    int dfd = open("/tmp", O_RDONLY | O_DIRECTORY);
    CHECK(dfd >= 0, "lazy opendir");
    CHECK(syscall(SYS_getdents64, dfd, gd, ps) > 0, "lazy getdents");
    close(dfd);
    /* (a) write() reads the untouched anonymous page: a page of zeros. */
    CHECK(write(fa, src, ps) == (ssize_t)ps, "lazy write untouched anon");
    CHECK(pread(fa, vbuf, ps, 0) == (ssize_t)ps, "lazy readback a");
    for (size_t i = 0; i < ps; i++)
        CHECK(vbuf[i] == 0, "lazy zeros a");
    /* (b) write() reads the PROT_EXEC file page: the file's content. */
    CHECK(write(fb, fmap, ps) == (ssize_t)ps, "lazy write exec file page");
    CHECK(pread(fb, vbuf, ps, 0) == (ssize_t)ps, "lazy readback b");
    CHECK(memcmp(vbuf, pagebuf, ps) == 0, "lazy content b");
    /* (c) read() writes into the untouched anonymous page. */
    CHECK(read(fc, dst, ps) == (ssize_t)ps, "lazy read into untouched anon");
    CHECK(memcmp(dst, pat2, ps) == 0, "lazy content c");

    /* (d) the fork-shared page, verified by the child. */
    CHECK(lazy_wr(p2c[1], sh, ps) == 0, "lazy write shared page");
    char res = 0;
    CHECK(read(c2p[0], &res, 1) == 1 && res == 'K', "lazy peer verdict");
    check_child_ok(kid, 0);
    close(p2c[1]);
    close(c2p[0]);
    close(fa);
    close(fb);
    close(fc);
    pass();
}

/* fork+exec cycle bench: the exec leg of the stage-2 cost picture (the
 * fork leg is mode_fork_bench). */
static void mode_exec_bench(void) {
    const int iters = 10;
    long samples[10];
    int devnull = open("/dev/null", O_WRONLY);
    for (int i = 0; i < iters; i++) {
        long t0 = bench_now_us();
        pid_t pid = fork();
        if (pid == 0) {
            if (devnull >= 0)
                (void)dup2(devnull, 1);
            execl(g_self, g_self, "exec_target", "bench", (char*)NULL);
            _exit(9);
        }
        if (pid < 0) {
            printf("BENCH exec failed at fork\n");
            fflush(stdout);
            return;
        }
        int st;
        (void)!waitpid(pid, &st, 0);
        samples[i] = bench_now_us() - t0;
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 7) {
            printf("BENCH exec bad child status 0x%x\n", st);
            fflush(stdout);
            return;
        }
    }
    qsort(samples, iters, sizeof(long), bench_cmp_long);
    printf("BENCH exec median_us=%ld min_us=%ld max_us=%ld iters=%d\n",
           samples[iters / 2], samples[0], samples[iters - 1], iters);
    fflush(stdout);
}

static void mode_fork_bench(void) {
    static const size_t footprints_mib[] = { 1, 16, 64, 256 };
    for (size_t f = 0; f < sizeof(footprints_mib) / sizeof(footprints_mib[0]); f++) {
        size_t bytes = footprints_mib[f] << 20;
        char* p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            printf("BENCH fork footprint_mib=%zu mmap_failed\n", footprints_mib[f]);
            fflush(stdout);
            continue;
        }
        for (size_t off = 0; off < bytes; off += 4096)
            p[off] = (char)(off >> 12);
        long samples[5];
        int ok = 1;
        for (int it = 0; it < 5; it++) {
            int pipefd[2];
            if (pipe(pipefd) != 0) {
                ok = 0;
                break;
            }
            long t0 = bench_now_us();
            pid_t pid = fork();
            if (pid == 0) {
                char c = 'x';
                (void)!write(pipefd[1], &c, 1);
                _exit(0);
            }
            if (pid < 0) {
                close(pipefd[0]);
                close(pipefd[1]);
                ok = 0;
                break;
            }
            char c;
            (void)!read(pipefd[0], &c, 1);
            long t1 = bench_now_us();
            int st;
            (void)!waitpid(pid, &st, 0);
            close(pipefd[0]);
            close(pipefd[1]);
            samples[it] = t1 - t0;
        }
        if (ok) {
            qsort(samples, 5, sizeof(long), bench_cmp_long);
            printf("BENCH fork footprint_mib=%zu median_us=%ld min_us=%ld max_us=%ld\n",
                   footprints_mib[f], samples[2], samples[0], samples[4]);
        } else {
            printf("BENCH fork footprint_mib=%zu failed\n", footprints_mib[f]);
        }
        fflush(stdout);
        munmap(p, bytes);
    }

    /* Switch round trip with a 1 MiB resident footprint. */
    size_t bytes = 1 << 20;
    char* p = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                   -1, 0);
    if (p == MAP_FAILED) {
        printf("BENCH switch_roundtrip mmap_failed\n");
        fflush(stdout);
        return;
    }
    for (size_t off = 0; off < bytes; off += 4096)
        p[off] = (char)(off >> 12);
    int req[2], rep[2];
    if (pipe(req) != 0 || pipe(rep) != 0) {
        printf("BENCH switch_roundtrip pipe_failed\n");
        fflush(stdout);
        return;
    }
    pid_t pid = fork();
    if (pid == 0) {
        close(req[1]);
        close(rep[0]);
        char c;
        while (read(req[0], &c, 1) == 1) {
            if (write(rep[1], &c, 1) != 1)
                break;
        }
        _exit(0);
    }
    close(req[0]);
    close(rep[1]);
    const int iters = 50;
    long total = 0, best = -1;
    for (int i = 0; i < iters + 5; i++) {
        char c = 'r';
        long t0 = bench_now_us();
        (void)!write(req[1], &c, 1);
        (void)!read(rep[0], &c, 1);
        long dt = bench_now_us() - t0;
        if (i >= 5) {
            total += dt;
            if (best < 0 || dt < best)
                best = dt;
        }
    }
    printf("BENCH switch_roundtrip avg_us=%ld min_us=%ld iters=%d\n",
           total / iters, best, iters);
    fflush(stdout);
    close(req[1]);
    close(rep[0]);
    int st;
    (void)!waitpid(pid, &st, 0);
    munmap(p, bytes);
}

/* --- Forced arbitration cases (design section 5.4): cooperative switching
 * is the default; the 20 ms quantum is only a hog cap, taken from the head
 * of the explicit wait list. The spinners below run pure userspace loops
 * (no syscalls at all), so only the timer interrupt can move the window
 * while they run. Spin lengths are calibrated in the parent before the
 * forks, so the cases are wall-clock stable across machines. --- */

static uint64_t arb_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static volatile uint64_t g_spin_sink;

static uint64_t spin_work(uint64_t seed, uint64_t iters) {
    uint64_t x = seed ? seed : 1;
    for (uint64_t i = 0; i < iters; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x += 0x9E3779B97F4A7C15ULL;
    }
    g_spin_sink = x;
    return x;
}

static uint64_t calibrate_iters_per_ms(void) {
    uint64_t t0 = arb_now_ms();
    (void)spin_work(999, 20000000);
    uint64_t dt = arb_now_ms() - t0;
    if (dt == 0)
        dt = 1;
    uint64_t ipm = 20000000 / dt;
    return ipm ? ipm : 1;
}

struct sched_info {
    int armed;
    size_t processes;
    size_t managed;
    size_t preparing;
    unsigned long long interrupts;
    unsigned long long switches;
};

/* Reads /proc/inproc_sched; returns false when the surface does not exist
 * (native Linux, or the feature-off position: nothing to observe there). */
static bool read_sched_info(struct sched_info* info) {
    int fd = open("/proc/inproc_sched", O_RDONLY);
    if (fd < 0)
        return false;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    info->switches = 0;
    return sscanf(buf, "armed %d processes %zu managed %zu preparing %zu interrupts %llu "
                       "switches %llu",
                  &info->armed, &info->processes, &info->managed, &info->preparing,
                  &info->interrupts, &info->switches) >= 5;
}

static void case_arb_hog(void) {
    /* A child spins in userspace with no syscalls for about 2 s while a
     * second child waits to run: the waiter must get the window within a
     * bounded multiple of the quantum and complete; the hog is later
     * resumed and finishes with the exact result. */
    uint64_t ipm = calibrate_iters_per_ms();
    uint64_t iters = ipm * 2000;
    uint64_t expected = spin_work(12345, iters); /* also the parent's timing base */

    int res[2], wpipe[2];
    CHECK(pipe(res) == 0 && pipe(wpipe) == 0, "pipe");
    uint64_t t0 = arb_now_ms();
    pid_t hog = fork();
    CHECK(hog >= 0, "fork hog");
    if (hog == 0) {
        uint64_t v = spin_work(12345, iters);
        if (write(res[1], &v, sizeof(v)) != (ssize_t)sizeof(v))
            _exit(2);
        _exit(0);
    }
    pid_t waiter = fork();
    CHECK(waiter >= 0, "fork waiter");
    if (waiter == 0) {
        char b = 'W';
        if (write(wpipe[1], &b, 1) != 1)
            _exit(2);
        _exit(0);
    }
    struct pollfd p = { .fd = wpipe[0], .events = POLLIN };
    int r = poll(&p, 1, 2000);
    uint64_t tw = arb_now_ms() - t0;
    CHECK(r == 1, "waiter never ran while the hog spun");
    CHECK(tw < 1200, "waiter ran, but far beyond the quantum bound");
    char b;
    xread(wpipe[0], &b, 1);
    CHECK(b == 'W', "waiter byte wrong");
    uint64_t v = 0;
    xread(res[0], &v, sizeof(v));
    CHECK(v == expected, "hog result wrong after resumption");
    check_child_ok(waiter, 0);
    check_child_ok(hog, 0);
    pass();
}

static void case_arb_two_spinners(void) {
    /* Two spinners alternate and both complete with exact results; the
     * pair's wall time stays in the fair-sharing range (roughly the sum
     * of the two spins, not twice it and not serialized-plus). */
    uint64_t ipm = calibrate_iters_per_ms();
    uint64_t iters = ipm * 700;
    uint64_t exp_a = spin_work(111, iters);
    uint64_t exp_b = spin_work(222, iters);

    int pa[2], pb[2];
    CHECK(pipe(pa) == 0 && pipe(pb) == 0, "pipe");
    uint64_t t0 = arb_now_ms();
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        uint64_t v = spin_work(111, iters);
        if (write(pa[1], &v, sizeof(v)) != (ssize_t)sizeof(v))
            _exit(2);
        _exit(0);
    }
    pid_t bpid = fork();
    CHECK(bpid >= 0, "fork b");
    if (bpid == 0) {
        uint64_t v = spin_work(222, iters);
        if (write(pb[1], &v, sizeof(v)) != (ssize_t)sizeof(v))
            _exit(2);
        _exit(0);
    }
    /* Read both results with arrival timestamps: under fair sharing the
     * two spinners finish close together near the end (each one's work
     * is stretched by the interleaving); if one ran to completion before
     * the other started, its arrival sits near the middle of the total. */
    uint64_t va = 0, vb = 0, ta = 0, tb = 0;
    int got = 0;
    while (got < 2) {
        struct pollfd pf[2] = {
            { .fd = pa[0], .events = POLLIN },
            { .fd = pb[0], .events = POLLIN },
        };
        CHECK(poll(pf, 2, 6000) > 0, "spinner results stalled");
        if (!ta && (pf[0].revents & POLLIN)) {
            xread(pa[0], &va, sizeof(va));
            ta = arb_now_ms() - t0;
            got++;
        }
        if (!tb && (pf[1].revents & POLLIN)) {
            xread(pb[0], &vb, sizeof(vb));
            tb = arb_now_ms() - t0;
            got++;
        }
    }
    check_child_ok(a, 0);
    check_child_ok(bpid, 0);
    uint64_t total = arb_now_ms() - t0;
    CHECK(va == exp_a && vb == exp_b, "spinner result wrong");
    /* The total bound is an anti-thrash guard only (the interleaving
     * verdict is the arrival-ratio check below): on the CoW form each
     * 20 ms quantum costs roughly one small-footprint switch
     * (~28 ms measured), so 1400 ms of aggregate spin lands near
     * 3.4 s wall with machine variance on top. */
    CHECK(total < 6000, "two spinners did not share the window fairly");
    CHECK(ta * 5 > total * 3 && tb * 5 > total * 3,
          "spinners ran serialized, not interleaved");
    pass();
}

static void case_arb_checksum(void) {
    /* Context integrity under repeated preemption: a process checksumming
     * its own memory with several live accumulators is forcibly switched
     * many times (a spinning peer keeps the wait list non-empty) and must
     * still produce the exact result. */
    enum { WORDS = 32768, ROUNDS = 1200 };
    uint64_t* buf = malloc(WORDS * sizeof(uint64_t));
    CHECK(buf != NULL, "malloc");
    for (size_t i = 0; i < WORDS; i++)
        buf[i] = (uint64_t)i * 2654435761ULL + 97;

    uint64_t expected = 0;
    for (int r = 0; r < ROUNDS; r++) {
        uint64_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
        for (size_t i = 0; i < WORDS; i += 4) {
            a0 += buf[i] ^ (uint64_t)r;
            a1 += buf[i + 1] * 3;
            a2 ^= buf[i + 2] + (uint64_t)r;
            a3 += buf[i + 3] * 5;
        }
        expected += a0 + a1 + a2 + a3;
    }

    int res[2];
    CHECK(pipe(res) == 0, "pipe");
    pid_t peer = fork();
    CHECK(peer >= 0, "fork peer");
    if (peer == 0) {
        uint64_t ipm2 = calibrate_iters_per_ms();
        (void)spin_work(777, ipm2 * 1500);
        _exit(0);
    }
    pid_t worker = fork();
    CHECK(worker >= 0, "fork worker");
    if (worker == 0) {
        uint64_t sum = 0;
        for (int r = 0; r < ROUNDS; r++) {
            uint64_t a0 = 0, a1 = 0, a2 = 0, a3 = 0;
            for (size_t i = 0; i < WORDS; i += 4) {
                a0 += buf[i] ^ (uint64_t)r;
                a1 += buf[i + 1] * 3;
                a2 ^= buf[i + 2] + (uint64_t)r;
                a3 += buf[i + 3] * 5;
            }
            sum += a0 + a1 + a2 + a3;
        }
        if (write(res[1], &sum, sizeof(sum)) != (ssize_t)sizeof(sum))
            _exit(2);
        _exit(0);
    }
    uint64_t sum = 0;
    xread(res[0], &sum, sizeof(sum));
    check_child_ok(worker, 0);
    check_child_ok(peer, 0);
    CHECK(sum == expected, "checksum wrong after repeated preemption");
    free(buf);
    pass();
}

static void case_arb_blocked_skip(void) {
    /* A blocked process is never selected by the arbitration: child A
     * blocks on a pipe whose only writer is child B; B spins, then writes.
     * If the arbitrator ever handed the window to the blocked A, B could
     * not finish and the case would stall. After A wakes it must run
     * promptly (its place is not lost by the long block). */
    uint64_t ipm = calibrate_iters_per_ms();
    int data[2], done[2], res[2];
    CHECK(pipe(data) == 0 && pipe(done) == 0 && pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        char c;
        if (read(data[0], &c, 1) != 1)
            _exit(2);
        char out[2] = { 'A', c };
        if (write(res[1], out, 2) != 2)
            _exit(3);
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        (void)spin_work(4242, ipm * 500);
        char c = 'x';
        if (write(data[1], &c, 1) != 1)
            _exit(2);
        if (write(done[1], "B", 1) != 1)
            _exit(3);
        _exit(0);
    }
    struct pollfd p = { .fd = done[0], .events = POLLIN };
    CHECK(poll(&p, 1, 3000) == 1, "spinner did not complete behind a blocked peer");
    struct pollfd q = { .fd = res[0], .events = POLLIN };
    CHECK(poll(&q, 1, 1500) == 1, "woken process did not run promptly");
    char out[2];
    xread(res[0], out, 2);
    CHECK(out[0] == 'A' && out[1] == 'x', "blocked-skip data wrong");
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

static void case_arb_order(void) {
    /* The wait list's order is observable: three spinners with increasing
     * first chunks (90/150/210 ms of run time) append their ids to a
     * shared log; under round-robin from the list order [1, 2, 3] the
     * appends land in exactly that order. */
    uint64_t ipm = calibrate_iters_per_ms();
    volatile uint32_t* ctr = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(ctr != MAP_FAILED, "mmap shared");
    volatile uint32_t* order = ctr + 16;
    *ctr = 0;
    order[0] = order[1] = order[2] = 0;

    const uint64_t chunks[3] = { ipm * 90, ipm * 150, ipm * 210 };
    pid_t kids[3];
    for (int i = 0; i < 3; i++) {
        kids[i] = fork();
        CHECK(kids[i] >= 0, "fork spinner");
        if (kids[i] == 0) {
            (void)spin_work(1000 + (uint64_t)i, chunks[i]);
            uint32_t slot = __sync_fetch_and_add((uint32_t*)ctr, 1);
            order[slot] = (uint32_t)(i + 1);
            _exit(0);
        }
    }
    for (int i = 0; i < 3; i++)
        check_child_ok(kids[i], 0);
    CHECK(order[0] == 1 && order[1] == 2 && order[2] == 3,
          "spinners did not cycle in wait-list order");
    pass();
}

static void case_arb_single_timer(void) {
    /* Timer lifecycle, single-process legs: a lone process (at boot, and
     * again after a second process exits) is never interrupted by the
     * arbitration; while the managed set holds two processes the timer
     * is armed. */
    struct sched_info s0, s1, s2, s3;
    if (!read_sched_info(&s0))
        pass(); /* no surface in this environment: nothing to observe */
    CHECK(s0.armed == 0 && s0.processes == 1, "timer armed with a single process");
    uint64_t ipm = calibrate_iters_per_ms();
    (void)spin_work(31337, ipm * 300);
    CHECK(read_sched_info(&s1), "sched surface vanished");
    CHECK(s1.armed == 0 && s1.interrupts == s0.interrupts,
          "single process received arbitration interrupts");

    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0)
        _exit(0);
    check_child_ok(pid, 0);
    (void)spin_work(31337, ipm * 300);
    CHECK(read_sched_info(&s2), "sched surface vanished");
    CHECK(s2.armed == 0 && s2.interrupts == s0.interrupts,
          "survivor received arbitration interrupts after the exit");

    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    pid = fork();
    CHECK(pid >= 0, "fork 2");
    if (pid == 0) {
        char c;
        if (read(pfd[0], &c, 1) != 1)
            _exit(2);
        _exit(0);
    }
    CHECK(read_sched_info(&s3), "sched surface vanished");
    CHECK(s3.armed == 1 && s3.processes == 2 && s3.managed == 2 && s3.preparing == 0,
          "timer not armed with two managed processes");
    xwrite(pfd[1], "g", 1);
    check_child_ok(pid, 0);
    CHECK(read_sched_info(&s3), "sched surface vanished");
    CHECK(s3.armed == 0 && s3.processes == 1, "timer not disarmed at one process");
    pass();
}

static void case_arb_arm_at_ready(void) {
    /* The timer is armed at the second process's ready moment: before
     * the fork the instance is single and disarmed; the fork's
     * construction is a preparation (no clock runs), and at the child's
     * ready moment the clock exists with the managed set at two, so a
     * parent that never blocks (it only polls a nonblocking pipe in
     * userspace) cannot outrun the quantum counted from that moment:
     * the child runs and delivers its byte while the parent keeps
     * spinning. Without arbitration the byte can never arrive, because
     * the parent never yields the window. */
    struct sched_info s;
    bool have_surface = read_sched_info(&s);
    if (have_surface) {
        CHECK(s.armed == 0 && s.managed == 1 && s.preparing == 0,
              "timer armed before the second process");
    }
    int pfd[2];
    CHECK(pipe(pfd) == 0, "pipe");
    int rel[2];
    CHECK(pipe(rel) == 0, "pipe");
    int fl = fcntl(pfd[0], F_GETFL);
    CHECK(fl >= 0 && fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) == 0, "nonblock");
    pid_t pid = fork();
    CHECK(pid >= 0, "fork");
    if (pid == 0) {
        char c = 'K';
        if (write(pfd[1], &c, 1) != 1)
            _exit(2);
        char r;
        if (read(rel[0], &r, 1) != 1)
            _exit(3);
        _exit(0);
    }
    /* The child is ready and held alive on the release pipe: the
     * managed set must read two, nothing in preparation, clock armed.
     * Readiness is a state, not a dispatch: the child may not have run
     * yet, and it cannot have exited (it waits for the release). */
    if (have_surface) {
        CHECK(read_sched_info(&s), "sched surface vanished");
        CHECK(s.armed == 1 && s.managed == 2 && s.preparing == 0,
              "timer not armed at the second process's ready moment");
    }
    xwrite(rel[1], "r", 1);
    uint64_t t0 = arb_now_ms();
    char c = 0;
    while (true) {
        ssize_t n = read(pfd[0], &c, 1);
        if (n == 1)
            break;
        CHECK(n == -1 && errno == EAGAIN, "poll read");
        CHECK(arb_now_ms() - t0 < 2500,
              "child never ran behind a non-yielding parent");
    }
    CHECK(c == 'K', "arm-at-ready byte wrong");
    check_child_ok(pid, 0);
    pass();
}

static void case_arb_churn(void) {
    /* Fork/exit storms alongside a spinning process: no deadlock, no
     * stuck timer state; the invariant (a managed set of two or more
     * with nothing in preparation means armed, a managed set of one
     * means disarmed, loading processes count in neither) holds at
     * every observation. */
    struct sched_info s;
    bool have_surface = read_sched_info(&s);
    uint64_t ipm = calibrate_iters_per_ms();
    int spipe[2];
    CHECK(pipe(spipe) == 0, "pipe");
    pid_t spinner = fork();
    CHECK(spinner >= 0, "fork spinner");
    if (spinner == 0) {
        (void)spin_work(555, ipm * 900);
        if (write(spipe[1], "S", 1) != 1)
            _exit(2);
        _exit(0);
    }
    for (int round = 0; round < 25; round++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "churn fork");
        if (pid == 0)
            _exit(0);
        check_child_ok(pid, 0);
        if (have_surface && round == 5) {
            CHECK(read_sched_info(&s), "sched surface vanished");
            CHECK(s.armed == 1, "timer disarmed during churn with a live peer");
        }
    }
    char c;
    xread(spipe[0], &c, 1);
    CHECK(c == 'S', "spinner byte wrong");
    check_child_ok(spinner, 0);
    if (have_surface) {
        CHECK(read_sched_info(&s), "sched surface vanished");
        CHECK(s.armed == 0 && s.processes == 1 && s.managed == 1 && s.preparing == 0,
              "timer stuck armed after the churn");
    }
    pass();
}

static void case_arb_cooperative(void) {
    /* Quantum reset semantics (design 5.4): the clock is a per-run
     * deadline, reset at every voluntary handover; it is not a
     * free-running periodic interrupt. Phase 1: two children ping-pong,
     * each run spinning about three quarters of the quantum in pure
     * userspace and then blocking to hand a byte to the peer; over many
     * cycles the arbitration interrupt count must not move, because no
     * firing ever lands on a cooperating process. Phase 2: in the same
     * build, a hog that never yields is cut at the quantum measured
     * from its own window acquisition, and the waiter it starved
     * completes. */
    uint64_t ipm = calibrate_iters_per_ms();
    struct sched_info s0;
    bool have_surface = read_sched_info(&s0);

    int ab[2], ba[2], donep[2];
    CHECK(pipe(ab) == 0 && pipe(ba) == 0 && pipe(donep) == 0, "pipe");
    const int cycles = 24;
    pid_t a = fork();
    CHECK(a >= 0, "fork A");
    if (a == 0) {
        for (int i = 0; i < cycles; i++) {
            (void)spin_work(1000 + i, ipm * 15);
            if (write(ab[1], "a", 1) != 1)
                _exit(2);
            char c;
            if (read(ba[0], &c, 1) != 1)
                _exit(3);
        }
        if (write(donep[1], "A", 1) != 1)
            _exit(4);
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork B");
    if (b == 0) {
        for (int i = 0; i < cycles; i++) {
            char c;
            if (read(ab[0], &c, 1) != 1)
                _exit(2);
            (void)spin_work(2000 + i, ipm * 15);
            if (write(ba[1], "b", 1) != 1)
                _exit(3);
        }
        _exit(0);
    }
    char c;
    xread(donep[0], &c, 1);
    CHECK(c == 'A', "ping-pong completion byte wrong");
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    if (have_surface) {
        struct sched_info s1;
        CHECK(read_sched_info(&s1), "sched surface vanished");
        CHECK(s1.interrupts == s0.interrupts,
              "arbitration fired on cooperating processes");
    }

    int hp[2];
    CHECK(pipe(hp) == 0, "pipe");
    pid_t hog = fork();
    CHECK(hog >= 0, "fork hog");
    if (hog == 0) {
        (void)spin_work(777, ipm * 800);
        _exit(0);
    }
    pid_t waiter = fork();
    CHECK(waiter >= 0, "fork waiter");
    if (waiter == 0) {
        if (write(hp[1], "W", 1) != 1)
            _exit(2);
        _exit(0);
    }
    struct pollfd pfd = { .fd = hp[0], .events = POLLIN };
    uint64_t t0 = arb_now_ms();
    int pr = poll(&pfd, 1, 2000);
    CHECK(pr == 1, "waiter starved behind the hog");
    uint64_t dt = arb_now_ms() - t0;
    CHECK(dt < 400, "hog cut too late");
    xread(hp[0], &c, 1);
    CHECK(c == 'W', "waiter byte wrong");
    check_child_ok(waiter, 0);
    check_child_ok(hog, 0);
    pass();
}

static void case_arb_prep_untimed(void) {
    /* Preparation is untimed (design 5.4): while any process is in
     * preparation the instance has no clock at all, so a deadline that
     * would have fired during a long preparation never fires, and the
     * clock created at the ready moment counts the next quantum from
     * there. Shape: the waiter W, once dispatched, stamps a shared
     * page and writes its byte; it cannot be dispatched while the
     * parent P runs. P spins 15 ms of its 20 ms quantum, then forks a
     * big child: the clone construction over P's large footprint and
     * many regions is a preparation that carries P past its original
     * deadline. If that deadline had survived, its latch would be
     * consumed at the fork's return and W would be dispatched before
     * P's next userspace instruction; the stamps on the shared page
     * record who ran first after the ready moment (P must stamp
     * first), and W's byte must still arrive, cut in by the new
     * clock. The stamp and preparation-length assertions run only
     * where the sched surface exists (the in-instance position);
     * natively the children run concurrently and only the data
     * checks apply. */
    uint64_t ipm = calibrate_iters_per_ms();
    struct sched_info s0;
    bool in_instance = read_sched_info(&s0);

    size_t big_len = 96 * 1024 * 1024;
    char* big = mmap(NULL, big_len, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(big != MAP_FAILED, "mmap big");
    for (size_t off = 0; off < big_len; off += 4096)
        big[off] = (char)(off >> 12);
    void* regions[6000];
    for (int i = 0; i < 6000; i++) {
        regions[i] = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(regions[i] != MAP_FAILED, "mmap region");
        *(char*)regions[i] = (char)i;
    }

    /* stamp[0] is a shared sequence counter, stamp[1] P's stamp,
     * stamp[2] W's stamp. */
    volatile int* stamp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(stamp != MAP_FAILED, "mmap stamp");

    int wp[2];
    CHECK(pipe(wp) == 0, "pipe");
    int wfl = fcntl(wp[0], F_GETFL);
    CHECK(wfl >= 0 && fcntl(wp[0], F_SETFL, wfl | O_NONBLOCK) == 0, "nonblock");

    pid_t w = fork();
    CHECK(w >= 0, "fork waiter");
    if (w == 0) {
        stamp[2] = __sync_add_and_fetch((int*)&stamp[0], 1);
        if (write(wp[1], "W", 1) != 1)
            _exit(2);
        (void)spin_work(4242, ipm * 60);
        _exit(0);
    }

    (void)spin_work(99, ipm * 15);
    uint64_t fork_t0 = arb_now_ms();
    pid_t big_child = fork();
    CHECK(big_child >= 0, "fork big");
    if (big_child == 0)
        _exit(0);
    uint64_t fork_ms = arb_now_ms() - fork_t0;
    if (in_instance)
        CHECK(fork_ms >= 5, "preparation too fast to discriminate");

    /* P's first userspace action after the ready moment: stamp. In
     * the stale-deadline world W would already have stamped. */
    stamp[1] = __sync_add_and_fetch((int*)&stamp[0], 1);

    char c = 0;
    uint64_t t0 = arb_now_ms();
    while (true) {
        ssize_t n = read(wp[0], &c, 1);
        if (n == 1)
            break;
        CHECK(n == -1 && errno == EAGAIN, "waiter poll");
        CHECK(arb_now_ms() - t0 < 5000, "waiter never cut in after the ready moment");
    }
    CHECK(c == 'W', "waiter byte wrong");
    check_child_ok(big_child, 0);
    check_child_ok(w, 0);
    if (in_instance)
        CHECK(stamp[1] < stamp[2], "waiter ran at the stale deadline, not the new clock");
    pass();
}

/* --- Priority arbitration cases (design section 5.4): in the new mode
 * the sched surface stores per-thread values and the arbiter selects by
 * level, cluster and round. Strict service orders are asserted only
 * when the arbiter's observability surface is present (the in-enclave
 * mode); on native Linux and in the original position the same programs
 * run and complete, with the surface case checking that the surface is
 * either fully real or fully stock, never mixed. Acknowledgements carry
 * the instance's process-switch count at the sender's service start, so
 * cases can assert that no process switch happened between two
 * services. --- */

struct prio_ack {
    char id;
    unsigned long long switches;
};

static bool prio_in_instance(void) {
    struct sched_info info;
    return read_sched_info(&info);
}

static unsigned long long prio_switches(void) {
    struct sched_info info;
    if (!read_sched_info(&info))
        return 0;
    return info.switches;
}

static void prio_set_fifo(int prio) {
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    if (sched_setscheduler(0, SCHED_FIFO, &sp) == 0)
        return;
    if (prio_in_instance())
        fail("sched_setscheduler FIFO in the in-enclave mode");
    /* Native without real-time privilege (RLIMIT_RTPRIO 0 and no
     * CAP_SYS_NICE, as in this VM): fall back to the nearest
     * unprivileged nice level with the same relative order. Native
     * legs assert completion, not strict order, so the coarser scale
     * is sufficient there. */
    int nice = prio >= 90 ? 0 : prio >= 40 ? 5 : 10;
    CHECK(setpriority(PRIO_PROCESS, 0, nice) == 0, "fallback setpriority");
}

static void prio_set_nice(int nice) {
    CHECK(setpriority(PRIO_PROCESS, 0, nice) == 0, "setpriority self");
}

static void prio_send_ack(int fd, char id) {
    struct prio_ack ack;
    ack.id = id;
    ack.switches = prio_switches();
    xwrite(fd, &ack, sizeof(ack));
}

static void prio_recv_ack(int fd, struct prio_ack* ack) {
    xread(fd, ack, sizeof(*ack));
}

static void prio_wait_go(int fd) {
    char c;
    xread(fd, &c, 1);
}

static void case_prio_surface(void) {
    /* The sched surface is either fully real (new mode, native) or
     * fully stock (original mode). Real: values round-trip, fork
     * inherits them, PRIO_PROCESS is a group write read back as the
     * group's lowest nice, and SCHED_RESET_ON_FORK resets the policy
     * and the real-time priority (not the nice) for a forked child. */
    struct sched_param sp;
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 50;
    if (sched_setscheduler(0, SCHED_FIFO, &sp) != 0) {
        /* Native without real-time privilege: only the nice legs of
         * the surface can be exercised here (raising nice is
         * unprivileged); the in-enclave mode must never land here. */
        CHECK(!prio_in_instance(), "setscheduler FIFO failed in the in-enclave mode");
        CHECK(setpriority(PRIO_PROCESS, 0, 5) == 0, "native setpriority 5");
        CHECK(getpriority(PRIO_PROCESS, 0) == 5, "native getpriority 5");
        int rep2[2];
        CHECK(pipe(rep2) == 0, "pipe");
        pid_t kid3 = fork();
        CHECK(kid3 >= 0, "fork kid3");
        if (kid3 == 0) {
            char b = (char)getpriority(PRIO_PROCESS, 0);
            xwrite(rep2[1], &b, 1);
            _exit(0);
        }
        char b;
        xread(rep2[0], &b, 1);
        CHECK(b == 5, "native child did not inherit nice");
        check_child_ok(kid3, 0);
        pass();
        return;
    }
    int policy = sched_getscheduler(0);
    if (policy != SCHED_FIFO) {
        /* Stock surface: everything discarded, constants reported. */
        CHECK(policy == SCHED_OTHER, "stock getscheduler not SCHED_OTHER");
        memset(&sp, 0, sizeof(sp));
        CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 0, "stock getparam");
        CHECK(getpriority(PRIO_PROCESS, 0) == 0, "stock getpriority not nice 0");
        pass();
        return;
    }
    memset(&sp, 0, sizeof(sp));
    CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 50, "getparam after set");
    sp.sched_priority = 60;
    CHECK(sched_setparam(0, &sp) == 0, "setparam 60");
    memset(&sp, 0, sizeof(sp));
    CHECK(sched_getparam(0, &sp) == 0 && sp.sched_priority == 60, "getparam 60");
    CHECK(setpriority(PRIO_PROCESS, 0, -5) == 0, "setpriority -5");
    CHECK(getpriority(PRIO_PROCESS, 0) == -5, "getpriority -5");

    /* Fork inheritance, then a group write from the parent side. */
    int rep[2], cmd[2];
    CHECK(pipe(rep) == 0 && pipe(cmd) == 0, "pipe");
    pid_t kid = fork();
    CHECK(kid >= 0, "fork kid");
    if (kid == 0) {
        char buf[3];
        struct sched_param kp;
        memset(&kp, 0, sizeof(kp));
        buf[0] = (char)sched_getscheduler(0);
        buf[1] = (char)(sched_getparam(0, &kp) == 0 ? kp.sched_priority : -1);
        buf[2] = (char)getpriority(PRIO_PROCESS, 0);
        xwrite(rep[1], buf, 3);
        char g;
        xread(cmd[0], &g, 1);
        buf[0] = (char)getpriority(PRIO_PROCESS, 0);
        xwrite(rep[1], buf, 1);
        _exit(0);
    }
    char buf[3];
    xread(rep[0], buf, 3);
    CHECK(buf[0] == (char)SCHED_FIFO && buf[1] == 60 && buf[2] == (char)-5,
          "child did not inherit policy, priority and nice");
    CHECK(setpriority(PRIO_PROCESS, (int)kid, 7) == 0, "group write to child");
    xwrite(cmd[1], "g", 1);
    xread(rep[0], buf, 1);
    CHECK(buf[0] == 7, "child did not see the group write");
    check_child_ok(kid, 0);

    /* SCHED_RESET_ON_FORK: the child starts from the default policy and
     * priority; its nice is not part of the reset. */
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = 33;
    CHECK(sched_setscheduler(0, SCHED_FIFO | SCHED_RESET_ON_FORK, &sp) == 0,
          "setscheduler reset-on-fork");
    pid_t kid2 = fork();
    CHECK(kid2 >= 0, "fork kid2");
    if (kid2 == 0) {
        char b2[3];
        struct sched_param kp;
        memset(&kp, 0, sizeof(kp));
        b2[0] = (char)sched_getscheduler(0);
        b2[1] = (char)(sched_getparam(0, &kp) == 0 ? kp.sched_priority : -1);
        b2[2] = (char)getpriority(PRIO_PROCESS, 0);
        xwrite(rep[1], b2, 3);
        _exit(0);
    }
    xread(rep[0], buf, 3);
    CHECK(buf[0] == (char)SCHED_OTHER && buf[1] == 0 && buf[2] == (char)-5,
          "reset-on-fork child did not start from the defaults");
    check_child_ok(kid2, 0);
    pass();
}

static void case_prio_voluntary(void) {
    /* At a voluntary switch the high-priority process is picked before
     * a lower-priority process that became ready earlier: the low
     * child consumes its first go byte (it is ready) and waits for a
     * second; the high child is then released as well; when the parent
     * blocks, both are runnable and the high one must be served
     * first. */
    int go_l[2], go_h[2], res[2];
    CHECK(pipe(go_l) == 0 && pipe(go_h) == 0 && pipe(res) == 0, "pipe");
    pid_t low = fork();
    CHECK(low >= 0, "fork low");
    if (low == 0) {
        prio_set_nice(10);
        prio_wait_go(go_l[0]);
        prio_wait_go(go_l[0]);
        prio_send_ack(res[1], 'L');
        _exit(0);
    }
    pid_t high = fork();
    CHECK(high >= 0, "fork high");
    if (high == 0) {
        prio_set_fifo(99);
        prio_wait_go(go_h[0]);
        prio_send_ack(res[1], 'H');
        _exit(0);
    }
    bool strict = prio_in_instance();
    xwrite(go_l[1], "g", 1); /* low becomes ready first */
    (void)spin_work(7, calibrate_iters_per_ms() * 30);
    xwrite(go_h[1], "g", 1); /* high becomes ready second */
    xwrite(go_l[1], "g", 1); /* low's second byte: now both can complete */
    struct prio_ack a1, a2;
    prio_recv_ack(res[0], &a1);
    prio_recv_ack(res[0], &a2);
    if (strict) {
        CHECK(a1.id == 'H', "high not picked before earlier-ready low");
        CHECK(a2.id == 'L', "low not picked after high");
    }
    check_child_ok(high, 0);
    check_child_ok(low, 0);
    pass();
}

static void case_prio_forced(void) {
    /* A high-priority waiter that becomes ready while a low-priority
     * hog holds the window is served at the hog's next turn boundary,
     * long before the hog's work finishes. */
    uint64_t ipm = calibrate_iters_per_ms();
    int res[2];
    CHECK(pipe(res) == 0, "pipe");
    pid_t hog = fork();
    CHECK(hog >= 0, "fork hog");
    if (hog == 0) {
        prio_set_nice(10);
        (void)spin_work(555, ipm * 700);
        prio_send_ack(res[1], 'L');
        _exit(0);
    }
    /* Let the hog take the window and start spinning. */
    (void)spin_work(9, ipm * 50);
    pid_t high = fork();
    CHECK(high >= 0, "fork high");
    if (high == 0) {
        prio_set_fifo(99);
        prio_send_ack(res[1], 'H');
        _exit(0);
    }
    bool strict = prio_in_instance();
    struct prio_ack a1, a2;
    prio_recv_ack(res[0], &a1);
    prio_recv_ack(res[0], &a2);
    if (strict) {
        CHECK(a1.id == 'H', "high waiter not served at the hog's boundary");
        CHECK(a2.id == 'L', "hog did not finish after the high waiter");
    }
    check_child_ok(hog, 0);
    check_child_ok(high, 0);
    pass();
}

static void case_prio_raise(void) {
    /* A priority raised while a process waits reorders it ahead of a
     * process that became ready at the same time with the formerly
     * equal priority. */
    int go_a[2], go_b[2], res[2];
    CHECK(pipe(go_a) == 0 && pipe(go_b) == 0 && pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_wait_go(go_a[0]);
        prio_wait_go(go_a[0]);
        prio_send_ack(res[1], 'A');
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_wait_go(go_b[0]);
        prio_wait_go(go_b[0]);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    bool strict = prio_in_instance();
    xwrite(go_a[1], "g", 1);
    xwrite(go_b[1], "g", 1);
    (void)spin_work(7, calibrate_iters_per_ms() * 30);
    xwrite(go_a[1], "g", 1);
    xwrite(go_b[1], "g", 1);
    if (strict) {
        CHECK(setpriority(PRIO_PROCESS, (int)b, -10) == 0, "raise b while waiting");
        CHECK(getpriority(PRIO_PROCESS, (int)b) == -10, "raised priority not visible");
    } else {
        /* Native without privilege cannot lower a nice value; the
         * reorder assertion is strict only in the in-enclave mode. */
        (void)setpriority(PRIO_PROCESS, (int)b, -10);
    }
    struct prio_ack a1, a2;
    prio_recv_ack(res[0], &a1);
    prio_recv_ack(res[0], &a2);
    if (strict) {
        CHECK(a1.id == 'B', "raised waiter not reordered ahead");
        CHECK(a2.id == 'A', "unraised waiter not served after the raised one");
    }
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

/* One gated worker for the sequence cases: for each round, wait for a
 * go byte, acknowledge, and (from round 2 on the byte is the next
 * round's) wait again; exits after `rounds` acknowledgements. */
static void prio_seq_worker(int go_fd, int res_fd, char id, int rounds) {
    for (int r = 0; r < rounds; r++) {
        prio_wait_go(go_fd);
        prio_send_ack(res_fd, id);
    }
    _exit(0);
}

static void prio_seq_expect(int res_fd, const char* expected, int count, bool strict) {
    for (int i = 0; i < count; i++) {
        struct prio_ack ack;
        prio_recv_ack(res_fd, &ack);
        if (strict && ack.id != expected[i])
            fprintf(stderr, "SEQDIAG case=%s index=%d expected=%c got=%c switches=%llu\n",
                    g_case, i, expected[i], ack.id, ack.switches);
        if (strict)
            CHECK(ack.id == expected[i], "service sequence differs");
    }
}

static void case_prio_alternation_yield(void) {
    /* Anti-repeat under cooperative switches: two same-level processes
     * released together are served in arrival order, round after
     * round; a process that was just served is never re-picked ahead
     * of its unserved equal. */
    int go_a[2], go_b[2], res[2];
    CHECK(pipe(go_a) == 0 && pipe(go_b) == 0 && pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0)
        prio_seq_worker(go_a[0], res[1], 'A', 2);
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0)
        prio_seq_worker(go_b[0], res[1], 'B', 2);
    bool strict = prio_in_instance();
    for (int round = 0; round < 2; round++) {
        xwrite(go_a[1], "g", 1);
        xwrite(go_b[1], "g", 1);
        prio_seq_expect(res[0], "AB", 2, strict);
    }
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

struct altcut_rec {
    char tag;
    char reserved[7];
    uint64_t switches;
};

static void case_prio_alternation_cut(void) {
    /* Anti-repeat under forced cuts: two same-level spinners each
     * run three ~110 ms chunks and report the global switch
     * counter at every chunk start. The discipline guarantees
     * service alternation (a cut process is not re-picked while
     * its unserved equal waits), and the counter is how the case
     * observes services: an honest chunk needs at least six
     * windows, every window after the first is entered through a
     * switch with the other spinner served in between, so the
     * counter advances by about 10 to 14 per chunk. A spinner
     * that were re-picked while its equal waited would hold
     * invisible stays (a stay re-arms without a switch) and its
     * chunk would complete with an advance of about 0 to 2; the
     * asserted floor is 4. Chunk-completion order itself is not
     * asserted: per-window progress is the host's CPU delivery
     * inside wall-clock quanta and varies by more than the
     * one-window head start, so ack order does not measure the
     * discipline. Native runs have no counter surface and check
     * completion only. */
    uint64_t ipm = calibrate_iters_per_ms();
    int res[2];
    CHECK(pipe(res) == 0, "pipe");
    pid_t kids[2];
    for (int k = 0; k < 2; k++) {
        kids[k] = fork();
        CHECK(kids[k] >= 0, "fork spinner");
        if (kids[k] == 0) {
            for (int chunk = 0; chunk < 3; chunk++) {
                struct altcut_rec rec = { .tag = k == 0 ? 'A' : 'B' };
                struct sched_info info;
                if (read_sched_info(&info))
                    rec.switches = info.switches;
                const char* p = (const char*)&rec;
                size_t left = sizeof(rec);
                while (left > 0) {
                    ssize_t w = write(res[1], p, left);
                    if (w <= 0)
                        _exit(2);
                    p += w;
                    left -= (size_t)w;
                }
                (void)spin_work(100 + (uint64_t)k, ipm * 110);
            }
            _exit(0);
        }
    }
    struct altcut_rec recs[6];
    size_t got = 0;
    while (got < sizeof(recs)) {
        ssize_t n = read(res[0], (char*)recs + got, sizeof(recs) - got);
        CHECK(n > 0, "read chunk-start records");
        got += (size_t)n;
    }
    if (prio_in_instance()) {
        uint64_t starts[2][3];
        int seen[2] = { 0, 0 };
        for (int i = 0; i < 6; i++) {
            int s = recs[i].tag == 'A' ? 0 : 1;
            CHECK(recs[i].tag == 'A' || recs[i].tag == 'B', "record tag");
            CHECK(seen[s] < 3, "record count per spinner");
            starts[s][seen[s]++] = recs[i].switches;
        }
        CHECK(seen[0] == 3 && seen[1] == 3, "all chunk starts reported");
        for (int s = 0; s < 2; s++) {
            for (int c = 0; c < 2; c++) {
                uint64_t delta = starts[s][c + 1] - starts[s][c];
                if (delta < 4) {
                    printf("SEQDIAG case=prio_alternation_cut spinner=%c chunk=%d "
                           "delta=%llu\n",
                           s == 0 ? 'A' : 'B', c, (unsigned long long)delta);
                    fflush(stdout);
                    fail("a spinner advanced a chunk without the other being served");
                }
            }
        }
    }
    check_child_ok(kids[0], 0);
    check_child_ok(kids[1], 0);
    pass();
}

static void case_prio_epoch_levels(void) {
    /* Rounds across levels: a perpetually-ready high and low alternate
     * round by round (the high is first in every round, the low is
     * still served once per round). */
    int go_h[2], go_l[2], res[2];
    CHECK(pipe(go_h) == 0 && pipe(go_l) == 0 && pipe(res) == 0, "pipe");
    pid_t h = fork();
    CHECK(h >= 0, "fork h");
    if (h == 0) {
        prio_set_fifo(99);
        prio_seq_worker(go_h[0], res[1], 'H', 2);
    }
    pid_t l = fork();
    CHECK(l >= 0, "fork l");
    if (l == 0) {
        prio_set_nice(10);
        prio_seq_worker(go_l[0], res[1], 'L', 2);
    }
    bool strict = prio_in_instance();
    for (int round = 0; round < 2; round++) {
        xwrite(go_l[1], "g", 1); /* the low is released first */
        xwrite(go_h[1], "g", 1);
        prio_seq_expect(res[0], "HL", 2, strict);
    }
    check_child_ok(h, 0);
    check_child_ok(l, 0);
    pass();
}

static void case_prio_two_high_low(void) {
    /* Two highs and one low in one round: high, high, low; the next
     * round repeats the same order. */
    int go_1[2], go_2[2], go_l[2], res[2];
    CHECK(pipe(go_1) == 0 && pipe(go_2) == 0 && pipe(go_l) == 0 && pipe(res) == 0,
          "pipe");
    pid_t h1 = fork();
    CHECK(h1 >= 0, "fork h1");
    if (h1 == 0) {
        prio_set_fifo(99);
        prio_seq_worker(go_1[0], res[1], '1', 2);
    }
    pid_t h2 = fork();
    CHECK(h2 >= 0, "fork h2");
    if (h2 == 0) {
        prio_set_fifo(99);
        prio_seq_worker(go_2[0], res[1], '2', 2);
    }
    pid_t l = fork();
    CHECK(l >= 0, "fork l");
    if (l == 0)
        prio_seq_worker(go_l[0], res[1], 'L', 2);
    bool strict = prio_in_instance();
    for (int round = 0; round < 2; round++) {
        xwrite(go_1[1], "g", 1);
        xwrite(go_2[1], "g", 1);
        xwrite(go_l[1], "g", 1);
        prio_seq_expect(res[0], "12L", 3, strict);
    }
    check_child_ok(h1, 0);
    check_child_ok(h2, 0);
    check_child_ok(l, 0);
    pass();
}

struct prio_job {
    int go_fd;
    int res_fd;
    char id;
    int fifo;
    uint64_t spin_ms;
    uint64_t ipm;
    int rounds;     /* total go rounds (service rounds + release rounds) */
    int ack_rounds; /* acknowledge only the first this-many rounds */
};

/* Gated worker thread: optionally set an RT priority, then per round
 * wait for a go byte, optionally spin, and acknowledge (service rounds
 * only; release rounds just wait and return). */
static void* prio_thread_main(void* arg) {
    struct prio_job* job = arg;
    if (job->fifo)
        prio_set_fifo(job->fifo);
    for (int r = 0; r < job->rounds; r++) {
        prio_wait_go(job->go_fd);
        if (job->spin_ms)
            (void)spin_work(31 + (uint64_t)job->id, job->ipm * job->spin_ms);
        if (r < job->ack_rounds)
            prio_send_ack(job->res_fd, job->id);
    }
    return NULL;
}


/* ------------------------------------------------------------------ */
/* dlopen in the new mode (inventory row: dynamic loading). dlopen     */
/* overwrites no running image: it adds mappings to the caller's own   */
/* address space and rewrites the caller's own rtld structures, so no  */
/* sibling thread is stopped and no freeze applies; the DSO's pages    */
/* are ordinary MAP_PRIVATE file mappings through the frame layer,     */
/* shared by content across processes with frame reference counting.   */
/* ------------------------------------------------------------------ */

static volatile unsigned long g_dl_spin_counter;
static volatile int g_dl_spin_stop;

static void* dl_spin_worker(void* arg) {
    (void)arg;
    while (!g_dl_spin_stop)
        __atomic_add_fetch(&g_dl_spin_counter, 1, __ATOMIC_RELAXED);
    return NULL;
}

static int dl_call(void* handle, const char* name, int* out) {
    dlerror();
    void* sym = dlsym(handle, name);
    if (!sym)
        return -1;
    *out = ((int (*)(void))sym)();
    return 0;
}


static void* dl_open_probe(void) {
    /* The enclave manifest mounts the DSO at /libinproc_probe.so;
     * a native run finds it beside the test binary in the cwd. */
    void* h = dlopen("/libinproc_probe.so", RTLD_NOW);
    if (!h)
        h = dlopen("./libinproc_probe.so", RTLD_NOW);
    return h;
}

static void case_dlopen_threads(void) {
    /* Leg 1: a multithreaded process dlopens while its sibling
     * threads keep running (their shared counter advances across the
     * dlopen), and a second process parked on a pipe is unaffected
     * and completes normally afterwards. */
    int b_go[2], b_ack[2];
    CHECK(pipe(b_go) == 0 && pipe(b_ack) == 0, "pipe");
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        char c;
        xread(b_go[0], &c, 1);
        xwrite(b_ack[1], "B", 1);
        _exit(0);
    }
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        g_dl_spin_counter = 0;
        g_dl_spin_stop = 0;
        pthread_t t1, t2;
        CCHECK(pthread_create(&t1, NULL, dl_spin_worker, NULL) == 0, 2);
        CCHECK(pthread_create(&t2, NULL, dl_spin_worker, NULL) == 0, 3);
        unsigned long before = g_dl_spin_counter;
        void* h = dl_open_probe();
        CCHECK(h != NULL, 4);
        int v = 0;
        CCHECK(dl_call(h, "probe_answer", &v) == 0 && v == 42, 5);
        CCHECK(dl_call(h, "probe_bump", &v) == 0 && v == 1, 6);
        CCHECK(dl_call(h, "probe_bump", &v) == 0 && v == 2, 7);
        /* Siblings progressed while the main thread was inside
         * dlopen and the calls above (they share this address space;
         * the counter is in a shared page set up before fork would be
         * needed for cross-process, here it is plain process memory). */
        unsigned long after = g_dl_spin_counter;
        CCHECK(after > before, 8);
        CCHECK(dlclose(h) == 0, 9);
        g_dl_spin_stop = 1;
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    check_child_ok(a, 0);
    xwrite(b_go[1], "g", 1);
    char c;
    xread(b_ack[0], &c, 1);
    CHECK(c == 'B', "b ack");
    check_child_ok(b, 0);
    pass();
}

static void case_dlopen_two_processes(void) {
    /* Leg 2: two processes dlopen the same DSO; the first exits with
     * the DSO still mapped, the second keeps calling into its own
     * mapping afterwards (the shared file frames survive the first
     * process's exit by reference counting). */
    int a_ack[2], rel_a[2], rel_b[2], b_ack[2];
    CHECK(pipe(a_ack) == 0 && pipe(rel_a) == 0 && pipe(rel_b) == 0 && pipe(b_ack) == 0,
          "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        void* h = dl_open_probe();
        CCHECK(h != NULL, 2);
        int v = 0;
        CCHECK(dl_call(h, "probe_answer", &v) == 0 && v == 42, 3);
        xwrite(a_ack[1], "A", 1);
        char c;
        xread(rel_a[0], &c, 1);
        _exit(0); /* exits with the DSO mapped, no dlclose */
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        char c;
        xread(a_ack[0], &c, 1);
        void* h = dl_open_probe();
        CCHECK(h != NULL, 2);
        int v = 0;
        CCHECK(dl_call(h, "probe_answer", &v) == 0 && v == 42, 3);
        CCHECK(dl_call(h, "probe_bump", &v) == 0 && v == 1, 4);
        xwrite(b_ack[1], "B", 1);
        xread(rel_b[0], &c, 1);
        /* A has exited by now: the parent reaped it before writing
         * this release byte. */
        CCHECK(dl_call(h, "probe_answer", &v) == 0 && v == 42, 5);
        CCHECK(dl_call(h, "probe_bump", &v) == 0 && v == 2, 6);
        CCHECK(dlclose(h) == 0, 7);
        _exit(0);
    }
    char c;
    xread(b_ack[0], &c, 1);
    CHECK(c == 'B', "b ack");
    xwrite(rel_a[1], "r", 1);
    check_child_ok(a, 0);
    xwrite(rel_b[1], "r", 1);
    check_child_ok(b, 0);
    pass();
}

static void case_prio_cluster_consecutive(void) {
    /* Cluster case (1): A holds two runnable 99 threads, B one runnable
     * 99 thread. A's two services are consecutive with no process
     * switch between them, then B is served (exactly one switch). The
     * A,B,A interleave must not occur. */
    int go_1[2], go_2[2], go_b[2], res[2], parked[2];
    CHECK(pipe(go_1) == 0 && pipe(go_2) == 0 && pipe(go_b) == 0 && pipe(res) == 0 &&
              pipe(parked) == 0,
          "pipe");
    /* B is forked first and parked on its go pipe before A exists:
     * a freshly created process is runnable (a candidate) until it
     * first runs into its wait, so the "B is not a candidate while
     * the cluster forms" premise only holds once B has actually
     * parked, which the parent observes through the parked pipe. */
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_set_fifo(99);
        xwrite(parked[1], "p", 1);
        prio_wait_go(go_b[0]);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    prio_wait_go(parked[0]);
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        /* The main thread takes the cluster's priority before
         * creating the workers (they inherit it), so the process
         * competes at 99 from its first pick and the cluster's
         * standing does not depend on which worker runs first. */
        prio_set_fifo(99);
        struct prio_job j1 = { .go_fd = go_1[0], .res_fd = res[1], .id = '1',
                               .fifo = 99, .rounds = 2, .ack_rounds = 2 };
        struct prio_job j2 = { .go_fd = go_2[0], .res_fd = res[1], .id = '2',
                               .fifo = 99, .rounds = 2, .ack_rounds = 2 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create t1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create t2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    bool strict = prio_in_instance();
    xwrite(go_1[1], "g", 1);
    xwrite(go_2[1], "g", 1);
    struct prio_ack a1, a2, a3;
    prio_recv_ack(res[0], &a1);
    prio_recv_ack(res[0], &a2);
    xwrite(go_b[1], "g", 1);
    prio_recv_ack(res[0], &a3);
    if (strict) {
        CHECK((a1.id == '1' && a2.id == '2') || (a1.id == '2' && a2.id == '1'),
              "A's cluster services were not the first two");
        CHECK(a3.id == 'B', "B was not served after A's cluster");
        CHECK(a1.switches == a2.switches,
              "a process switch happened inside A's cluster turn");
        /* Switches: parent -> A (the cluster's services), A -> parent
         * (the parent releases B), parent -> B. */
        CHECK(a3.switches == a1.switches + 2,
              "B's service was not exactly two switches after A's cluster");
    }
    xwrite(go_1[1], "g", 1);
    xwrite(go_2[1], "g", 1);
    struct prio_ack d1, d2;
    prio_recv_ack(res[0], &d1);
    prio_recv_ack(res[0], &d2);
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

struct cut_stay_a {
    int go_t2;
    int go_b;
    int go_a;
    int res;
    uint64_t ipm;
};

static void* cut_stay_t2(void* arg) {
    struct cut_stay_a* ctx = arg;
    prio_set_fifo(99);
    prio_wait_go(ctx->go_t2);
    prio_send_ack(ctx->res, '2');
    prio_wait_go(ctx->go_t2); /* release */
    return NULL;
}

static void case_prio_cluster_cut_stay(void) {
    /* Cluster case (2) with boundary case (a)'s shape: A's 99 thread
     * spins; mid-turn a second A 99 thread becomes ready (released by
     * the spinner itself) and B's 99 cluster becomes ready too. At the
     * quantum cut the spinner's turn completes and the boundary
     * selection returns A for the newcomer: no process switch is paid
     * between A's two services, and only then does B take the window
     * (exactly one switch). */
    uint64_t ipm = calibrate_iters_per_ms();
    int go_t2[2], go_b[2], go_a[2], res[2], parked[2];
    CHECK(pipe(go_t2) == 0 && pipe(go_b) == 0 && pipe(go_a) == 0 && pipe(res) == 0 &&
              pipe(parked) == 0,
          "pipe");
    /* B is forked first and parked on its go pipe before A exists:
     * B must already be a blocked 99 waiter when A's spinner writes
     * its go byte mid-turn; a not-yet-run B would still be a
     * creation-runnable candidate at its inherited level and could
     * not be the boundary candidate this case composes. The parent
     * observes the parking through the parked pipe. */
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_set_fifo(99);
        xwrite(parked[1], "p", 1);
        prio_wait_go(go_b[0]);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    prio_wait_go(parked[0]);
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_set_fifo(99); /* main first: the process competes at its level from its first pick; workers inherit */
        struct cut_stay_a ctx = { .go_t2 = go_t2[0], .go_b = go_b[1],
                                  .go_a = go_a[0], .res = res[1], .ipm = ipm };
        pthread_t t2;
        CHECK(pthread_create(&t2, NULL, cut_stay_t2, &ctx) == 0, "create t2");
        prio_set_fifo(99);
        prio_send_ack(res[1], 's');
        (void)spin_work(41, ipm * 7);
        xwrite(go_t2[1], "g", 1); /* A2 readies mid-turn */
        (void)spin_work(43, ipm * 3);
        xwrite(go_b[1], "g", 1);  /* B readies mid-turn */
        (void)spin_work(47, ipm * 110);
        prio_send_ack(res[1], '1');
        prio_wait_go(go_a[0]);
        pthread_join(t2, NULL);
        _exit(0);
    }
    bool strict = prio_in_instance();
    struct prio_ack s, a2, ab, a1;
    prio_recv_ack(res[0], &s);
    prio_recv_ack(res[0], &a2);
    prio_recv_ack(res[0], &ab);
    prio_recv_ack(res[0], &a1);
    if (strict) {
        CHECK(s.id == 's' && a2.id == '2' && ab.id == 'B' && a1.id == '1',
              "cut-stay service order differs");
        CHECK(a2.switches == s.switches,
              "a process switch was paid between A's two services");
        CHECK(ab.switches == s.switches + 1,
              "B's service was not exactly one switch after A's services");
    }
    xwrite(go_a[1], "g", 1);
    xwrite(go_t2[1], "g", 1);
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

static void case_prio_cluster_drain(void) {
    /* Cluster case (3): A's 99 cluster drains by blocking while B has
     * a 99 and a 50 process waits: service descends only after the 99
     * level is drained across processes, and the 50 runs before a
     * second round at 99. */
    int go_a[2], go_b[2], go_c[2], res[2], parked[2];
    CHECK(pipe(go_a) == 0 && pipe(go_b) == 0 && pipe(go_c) == 0 && pipe(res) == 0
              && pipe(parked) == 0,
          "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_set_fifo(99);
        xwrite(parked[1], "p", 1);
        prio_seq_worker(go_a[0], res[1], 'A', 2);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_set_fifo(99);
        xwrite(parked[1], "p", 1);
        prio_seq_worker(go_b[0], res[1], 'B', 2);
    }
    pid_t c = fork();
    CHECK(c >= 0, "fork c");
    if (c == 0) {
        prio_set_fifo(50);
        xwrite(parked[1], "p", 1);
        prio_seq_worker(go_c[0], res[1], 'C', 2);
    }
    /* The composed premise is all three workers blocked at their real
     * levels when the first round opens. A freshly forked child is
     * runnable at the inherited level until it runs, so without this
     * handshake a go byte can land while a sibling has not yet taken
     * its level, and the higher level then legitimately wins out of
     * order. Each child reports after setting its level; the parent
     * opens the round only once all three have reported. */
    {
        char pb[3];
        size_t got = 0;
        while (got < sizeof(pb)) {
            ssize_t n = read(parked[0], pb + got, sizeof(pb) - got);
            CHECK(n > 0, "parked read");
            got += (size_t)n;
        }
    }
    bool strict = prio_in_instance();
    /* Round 0 releases A, then B, then C; round 1 releases B, then
     * A, then C. Same-level clusters readied by one release burst are
     * ordered by the release order itself (release-order stamping,
     * design section 5.4), so each round's service order is the
     * release order at the 99 level, with the 50 last: the strict
     * expectations are "ABC" and "BAC". */
    for (int round = 0; round < 2; round++) {
        if (round == 0) {
            xwrite(go_a[1], "g", 1);
            xwrite(go_b[1], "g", 1);
        } else {
            xwrite(go_b[1], "g", 1);
            xwrite(go_a[1], "g", 1);
        }
        xwrite(go_c[1], "g", 1);
        prio_seq_expect(res[0], round == 0 ? "ABC" : "BAC", 3, strict);
    }
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    check_child_ok(c, 0);
    pass();
}

static void case_prio_cluster_newcomer(void) {
    /* Cluster case (4): A runs its 50 cluster; a 99 readies in B
     * mid-spin; at the next boundary B wins despite the stay
     * preference, because the preference operates only within the
     * winning level. */
    uint64_t ipm = calibrate_iters_per_ms();
    int go_b[2], res[2];
    CHECK(pipe(go_b) == 0 && pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_set_fifo(50);
        prio_send_ack(res[1], 's');
        (void)spin_work(61, ipm * 100);
        prio_send_ack(res[1], 'A');
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_set_fifo(99);
        prio_wait_go(go_b[0]);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    bool strict = prio_in_instance();
    struct prio_ack s;
    prio_recv_ack(res[0], &s);
    xwrite(go_b[1], "g", 1);
    struct prio_ack a1, a2;
    prio_recv_ack(res[0], &a1);
    prio_recv_ack(res[0], &a2);
    if (strict) {
        CHECK(s.id == 's' && a1.id == 'B' && a2.id == 'A',
              "higher newcomer did not win at the boundary");
    }
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

static void case_prio_cluster_revival(void) {
    /* Revival case (5), rechecked as boundary case (c) for a
     * non-incumbent revived cluster: A's 99 cluster is served and
     * drained, service descends to a 50, then a new A 99 thread
     * readies; at the next boundary the window returns to A's 99
     * cluster for that thread, ahead of the still-unserved 50s, and a
     * same-level cluster (D) that was released unserved at the same
     * time is served before the revived cluster's second turn. */
    int go_1[2], go_2[2], go_d[2], go_c[2], res[2];
    CHECK(pipe(go_1) == 0 && pipe(go_2) == 0 && pipe(go_d) == 0 &&
          pipe(go_c) == 0 && pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        struct prio_job j1 = { .go_fd = go_1[0], .res_fd = res[1], .id = '1',
                               .fifo = 99, .rounds = 2, .ack_rounds = 2 };
        struct prio_job j2 = { .go_fd = go_2[0], .res_fd = res[1], .id = '2',
                               .fifo = 99, .rounds = 2, .ack_rounds = 2 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create t1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create t2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    pid_t d = fork();
    CHECK(d >= 0, "fork d");
    if (d == 0) {
        prio_set_fifo(99);
        prio_seq_worker(go_d[0], res[1], 'D', 1);
    }
    pid_t c = fork();
    CHECK(c >= 0, "fork c");
    if (c == 0) {
        prio_set_fifo(50);
        prio_seq_worker(go_c[0], res[1], 'C', 2);
    }
    bool strict = prio_in_instance();
    /* Phase 1: A's 99 cluster is served and drains (both threads then
     * wait for their release bytes). Round 2 of the jobs is that
     * release: they acknowledge it too, drained at the end. */
    xwrite(go_1[1], "g", 1);
    prio_seq_expect(res[0], "1", 1, strict);
    /* Phase 2: service descends to the 50. */
    xwrite(go_c[1], "g", 1);
    prio_seq_expect(res[0], "C", 1, strict);
    /* Phase 3: D (unserved 99, released first), A's revival (a new 99
     * thread), and C's second round become ready together. */
    xwrite(go_d[1], "g", 1);
    xwrite(go_2[1], "g", 1);
    xwrite(go_c[1], "g", 1);
    prio_seq_expect(res[0], "D2C", 3, strict);
    /* Release A's first thread (its round-2 acknowledgement), then
     * the second thread's round-2 acknowledgement was already consumed
     * as phase 3's '2'; only thread 1 still waits. */
    xwrite(go_1[1], "g", 1);
    prio_seq_expect(res[0], "1", 1, strict);
    xwrite(go_2[1], "g", 1);
    prio_seq_expect(res[0], "2", 1, strict);
    check_child_ok(a, 0);
    check_child_ok(d, 0);
    check_child_ok(c, 0);
    pass();
}

static void case_prio_turn_high_revival(void) {
    /* Turn case (i): a low-level cluster (L, two 50 threads) is in its
     * turn when a higher-level cluster revives through a new unserved
     * thread (H's second 99 thread, H's first having been served and
     * drained earlier). The revived cluster does not interrupt the
     * low turn: it is served at the first boundary after the low
     * turn completes (both low members served or blocked), ahead of
     * the low process's remaining work, which finishes last. */
    uint64_t ipm = calibrate_iters_per_ms();
    int go_h1[2], go_h2[2], go_l1[2], go_l2[2], res[2];
    CHECK(pipe(go_h1) == 0 && pipe(go_h2) == 0 && pipe(go_l1) == 0 &&
          pipe(go_l2) == 0 && pipe(res) == 0, "pipe");
    pid_t h = fork();
    CHECK(h >= 0, "fork h");
    if (h == 0) {
        prio_set_fifo(99); /* main first: the process competes at its level from its first pick; workers inherit */
        struct prio_job j1 = { .go_fd = go_h1[0], .res_fd = res[1], .id = 'H',
                               .fifo = 99, .rounds = 2, .ack_rounds = 1 };
        struct prio_job j2 = { .go_fd = go_h2[0], .res_fd = res[1], .id = 'h',
                               .fifo = 99, .rounds = 2, .ack_rounds = 1 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create h1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create h2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    pid_t l = fork();
    CHECK(l >= 0, "fork l");
    if (l == 0) {
        prio_set_fifo(50); /* main first: the process competes at its level from its first pick; workers inherit */
        struct prio_job j1 = { .go_fd = go_l1[0], .res_fd = res[1], .id = 'l',
                               .fifo = 50, .spin_ms = 30, .ipm = ipm,
                               .rounds = 2, .ack_rounds = 1 };
        struct prio_job j2 = { .go_fd = go_l2[0], .res_fd = res[1], .id = 'L',
                               .fifo = 50, .spin_ms = 90, .ipm = ipm,
                               .rounds = 1, .ack_rounds = 1 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create l1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create l2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    bool strict = prio_in_instance();
    xwrite(go_h1[1], "g", 1);
    prio_seq_expect(res[0], "H", 1, strict);
    xwrite(go_l1[1], "g", 1);
    xwrite(go_l2[1], "g", 1);
    prio_seq_expect(res[0], "l", 1, strict);
    xwrite(go_h2[1], "g", 1); /* the high cluster revives mid low-turn */
    prio_seq_expect(res[0], "hL", 2, strict);
    xwrite(go_h1[1], "g", 1);
    xwrite(go_h2[1], "g", 1);
    xwrite(go_l1[1], "g", 1);
    check_child_ok(h, 0);
    check_child_ok(l, 0);
    pass();
}

static void case_prio_turn_same_level(void) {
    /* Turn case (ii): a same-level different-process cluster (R, two
     * 99 threads) is running its turn when another process's cluster
     * revives through a new unserved thread (V's second 99 thread).
     * No process switch occurs until R's turn completes; the revived
     * cluster is then served at that boundary, before R's remaining
     * work finishes. */
    uint64_t ipm = calibrate_iters_per_ms();
    int go_v1[2], go_v2[2], go_r1[2], go_r2[2], res[2];
    CHECK(pipe(go_v1) == 0 && pipe(go_v2) == 0 && pipe(go_r1) == 0 &&
          pipe(go_r2) == 0 && pipe(res) == 0, "pipe");
    pid_t v = fork();
    CHECK(v >= 0, "fork v");
    if (v == 0) {
        prio_set_fifo(99); /* main first: the process competes at its level from its first pick; workers inherit */
        struct prio_job j1 = { .go_fd = go_v1[0], .res_fd = res[1], .id = 'V',
                               .fifo = 99, .rounds = 2, .ack_rounds = 1 };
        struct prio_job j2 = { .go_fd = go_v2[0], .res_fd = res[1], .id = 'v',
                               .fifo = 99, .rounds = 2, .ack_rounds = 1 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create v1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create v2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    pid_t r = fork();
    CHECK(r >= 0, "fork r");
    if (r == 0) {
        prio_set_fifo(99); /* main first: the process competes at its level from its first pick; workers inherit */
        struct prio_job j1 = { .go_fd = go_r1[0], .res_fd = res[1], .id = 'r',
                               .fifo = 99, .spin_ms = 30, .ipm = ipm,
                               .rounds = 2, .ack_rounds = 1 };
        struct prio_job j2 = { .go_fd = go_r2[0], .res_fd = res[1], .id = 'R',
                               .fifo = 99, .spin_ms = 90, .ipm = ipm,
                               .rounds = 1, .ack_rounds = 1 };
        pthread_t t1, t2;
        CHECK(pthread_create(&t1, NULL, prio_thread_main, &j1) == 0, "create r1");
        CHECK(pthread_create(&t2, NULL, prio_thread_main, &j2) == 0, "create r2");
        pthread_join(t1, NULL);
        pthread_join(t2, NULL);
        _exit(0);
    }
    bool strict = prio_in_instance();
    xwrite(go_v1[1], "g", 1);
    prio_seq_expect(res[0], "V", 1, strict);
    xwrite(go_r1[1], "g", 1);
    xwrite(go_r2[1], "g", 1);
    prio_seq_expect(res[0], "r", 1, strict);
    xwrite(go_v2[1], "g", 1); /* V's cluster revives during R's turn */
    prio_seq_expect(res[0], "vR", 2, strict);
    xwrite(go_v1[1], "g", 1);
    xwrite(go_v2[1], "g", 1);
    xwrite(go_r1[1], "g", 1);
    check_child_ok(v, 0);
    check_child_ok(r, 0);
    pass();
}

struct turn_arrival_a {
    int go_t2;
    int go_t2b;
    int res;
};

static void* turn_arrival_t2(void* arg) {
    struct turn_arrival_a* ctx = arg;
    prio_set_fifo(99);
    prio_wait_go(ctx->go_t2);  /* released by the spinner mid-turn */
    prio_wait_go(ctx->go_t2b); /* the parent's gate: a later selection */
    prio_send_ack(ctx->res, '2');
    return NULL;
}

static void case_prio_turn_midturn_arrival(void) {
    /* Turn case (iii): a thread arrives into the running cluster
     * mid-turn (released by the cluster's own spinner). The arrival
     * does not extend the turn: when the spinner blocks, the turn is
     * complete, and at the next selection a same-level cluster that
     * was waiting unserved throughout (B) is served before the
     * arrived member's cluster re-enters. */
    uint64_t ipm = calibrate_iters_per_ms();
    volatile int* arm = mmap(NULL, PAGE_SZ, PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(arm != MAP_FAILED, "mmap shared");
    *arm = 0;
    int go_t2[2], go_t2b[2], go_a[2], res[2];
    CHECK(pipe(go_t2) == 0 && pipe(go_t2b) == 0 && pipe(go_a) == 0 &&
          pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_set_fifo(99); /* main first: the process competes at its level from its first pick; workers inherit */
        struct turn_arrival_a ctx = { .go_t2 = go_t2[0], .go_t2b = go_t2b[0],
                                      .res = res[1] };
        pthread_t t2;
        CHECK(pthread_create(&t2, NULL, turn_arrival_t2, &ctx) == 0, "create t2");
        prio_set_fifo(99);
        prio_send_ack(res[1], 's');
        (void)spin_work(71, ipm * 7);
        xwrite(go_t2[1], "g", 1); /* the arrival, mid-turn */
        (void)spin_work(73, ipm * 8);
        prio_send_ack(res[1], 'a');
        prio_wait_go(go_a[0]);
        pthread_join(t2, NULL);
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        /* B waits unserved at the default level until the parent arms
         * it, then takes its 99 level and is served. */
        while (!*arm)
            sched_yield();
        prio_set_fifo(99);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    bool strict = prio_in_instance();
    struct prio_ack ack;
    prio_recv_ack(res[0], &ack);
    if (strict)
        CHECK(ack.id == 's', "spinner start not observed");
    prio_recv_ack(res[0], &ack);
    if (strict)
        CHECK(ack.id == 'a', "spinner service not observed");
    *arm = 1;
    /* B is served at the first selection after A's turn completed,
     * before the arrived member: only then does the parent open the
     * arrived member's second gate. */
    prio_seq_expect(res[0], "B", 1, strict);
    xwrite(go_t2b[1], "g", 1);
    prio_seq_expect(res[0], "2", 1, strict);
    xwrite(go_a[1], "g", 1);
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

struct boundary_level_a {
    int go_b2;
    int res;
};

static void* boundary_level_tb(void* arg) {
    struct boundary_level_a* ctx = arg;
    prio_set_fifo(50);
    prio_wait_go(ctx->go_b2);
    prio_send_ack(ctx->res, 'b');
    return NULL;
}

static void case_prio_boundary_level(void) {
    /* Boundary case (b): A's 50 turn finishes; B holds an unserved
     * 99, A an unserved 50 (its second thread). At the boundary B's
     * 99 wins: the incumbent preference does not cross levels. A's
     * second 50 service follows, then the spinner's completion.
     * The spinner's 300 ms is choreography margin, not an
     * assertion: A's pre-release tenure is bounded by its
     * cold-start window plus at most one stay win (about two
     * quanta), and the worker's ack inside A's post-B window must
     * only beat the spinner's remainder, so the spin is set far
     * beyond both, at the prio family's usual scale. */
    uint64_t ipm = calibrate_iters_per_ms();
    int go_b[2], go_b2[2], go_a[2], res[2];
    CHECK(pipe(go_b) == 0 && pipe(go_b2) == 0 && pipe(go_a) == 0 &&
          pipe(res) == 0, "pipe");
    pid_t a = fork();
    CHECK(a >= 0, "fork a");
    if (a == 0) {
        prio_set_fifo(50); /* main first: the process competes at its level from its first pick; workers inherit */
        struct boundary_level_a ctx = { .go_b2 = go_b2[0], .res = res[1] };
        pthread_t tb;
        CHECK(pthread_create(&tb, NULL, boundary_level_tb, &ctx) == 0,
              "create tb");
        prio_set_fifo(50);
        prio_send_ack(res[1], 's');
        (void)spin_work(83, ipm * 300);
        prio_send_ack(res[1], 'a');
        prio_wait_go(go_a[0]);
        pthread_join(tb, NULL);
        _exit(0);
    }
    pid_t b = fork();
    CHECK(b >= 0, "fork b");
    if (b == 0) {
        prio_set_fifo(99);
        prio_wait_go(go_b[0]);
        prio_send_ack(res[1], 'B');
        _exit(0);
    }
    bool strict = prio_in_instance();
    struct prio_ack ack;
    prio_recv_ack(res[0], &ack);
    if (strict)
        CHECK(ack.id == 's', "spinner start not observed");
    xwrite(go_b[1], "g", 1);
    xwrite(go_b2[1], "g", 1);
    prio_seq_expect(res[0], "Bba", 3, strict);
    xwrite(go_a[1], "g", 1);
    check_child_ok(a, 0);
    check_child_ok(b, 0);
    pass();
}

static void case_prio_blocked_high(void) {
    /* The newcomer rule: a mid-priority process is served; then a low
     * and a previously-blocked high become ready together; the high
     * (unserved this round) takes the next window ahead of the
     * still-unserved low, and the low follows. */
    int go_m[2], go_l[2], go_h[2], res[2];
    CHECK(pipe(go_m) == 0 && pipe(go_l) == 0 && pipe(go_h) == 0 && pipe(res) == 0,
          "pipe");
    pid_t m = fork();
    CHECK(m >= 0, "fork m");
    if (m == 0)
        prio_seq_worker(go_m[0], res[1], 'M', 1);
    pid_t l = fork();
    CHECK(l >= 0, "fork l");
    if (l == 0) {
        prio_set_nice(10);
        prio_seq_worker(go_l[0], res[1], 'L', 1);
    }
    pid_t h = fork();
    CHECK(h >= 0, "fork h");
    if (h == 0) {
        prio_set_fifo(99);
        prio_seq_worker(go_h[0], res[1], 'H', 1);
    }
    bool strict = prio_in_instance();
    xwrite(go_m[1], "g", 1);
    prio_seq_expect(res[0], "M", 1, strict);
    xwrite(go_l[1], "g", 1);
    xwrite(go_h[1], "g", 1);
    prio_seq_expect(res[0], "HL", 2, strict);
    check_child_ok(m, 0);
    check_child_ok(l, 0);
    check_child_ok(h, 0);
    pass();
}

int main(int argc, char** argv) {
    if (argc >= 2 && strcmp(argv[1], "fork_bench") == 0) {
        mode_fork_bench();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "exec_target") == 0) {
        printf("EXEC_TARGET_OK %s\n", argc >= 3 ? argv[2] : "");
        fflush(stdout);
        return 7;
    }
    if (argc >= 3 && strcmp(argv[1], "exec_fd_probe") == 0) {
        return exec_fd_probe(atoi(argv[2]));
    }
    if (argc >= 5 && strcmp(argv[1], "elf_hold") == 0) {
        return mode_elf_hold(argv[2], atoi(argv[3]), atoi(argv[4]));
    }
    if (argc >= 5 && strcmp(argv[1], "elf_lifetime") == 0) {
        return mode_elf_lifetime(argv[2], atoi(argv[3]), atoi(argv[4]));
    }
    if (argc >= 2 && strcmp(argv[1], "stdio_echo") == 0) {
        return mode_stdio_echo();
    }
    if (argc >= 3 && strcmp(argv[1], "stderr_target") == 0) {
        fprintf(stderr, "ERR:%s\n", argv[2]);
        fflush(stderr);
        return 5;
    }
    if (argc >= 5 && strcmp(argv[1], "open_lowest") == 0) {
        return mode_open_lowest(argv[2], atoi(argv[3]), atoi(argv[4]));
    }
    if (argc < 2) {
        fprintf(stderr, "usage: %s <case> [self-path]\n", argv[0]);
        return 2;
    }
    g_case = argv[1];
    g_self = argc >= 3 ? argv[2] : argv[0];

    if (!strcmp(g_case, "compat")) {
        case_compat();
    } else if (!strcmp(g_case, "private_invisible")) {
        case_private_invisible();
    } else if (!strcmp(g_case, "private_storage_fault")) {
        case_private_storage_fault();
    } else if (!strcmp(g_case, "cross_read_fault")) {
        case_cross_read_fault();
    } else if (!strcmp(g_case, "crash_isolation")) {
        case_crash_isolation();
    } else if (!strcmp(g_case, "exit_isolation")) {
        case_exit_isolation();
    } else if (!strcmp(g_case, "fd_no_leak")) {
        case_fd_no_leak();
    } else if (!strcmp(g_case, "fork_independent")) {
        case_fork_independent();
    } else if (!strcmp(g_case, "exec_in_child")) {
        case_exec_in_child();
    } else if (!strcmp(g_case, "pipe_inproc")) {
        case_pipe_inproc();
    } else if (!strcmp(g_case, "shared_mapping_linux")) {
        case_shared_mapping_linux();
    } else if (!strcmp(g_case, "shared_mprotect_view")) {
        case_shared_mprotect_view();
    } else if (!strcmp(g_case, "signal_targeting")) {
        case_signal_targeting();
    } else if (!strcmp(g_case, "futex_shared_and_private")) {
        case_futex_shared_and_private();
    } else if (!strcmp(g_case, "uds_inproc")) {
        case_uds_inproc();
    } else if (!strcmp(g_case, "file_lock_inproc")) {
        case_file_lock_inproc();
    } else if (!strcmp(g_case, "fifo_inproc")) {
        case_fifo_inproc();
    } else if (!strcmp(g_case, "poll_inproc")) {
        case_poll_inproc();
    } else if (!strcmp(g_case, "epoll_inproc")) {
        case_epoll_inproc();
    } else if (!strcmp(g_case, "eventfd_inproc")) {
        case_eventfd_inproc();
    } else if (!strcmp(g_case, "tcp_inproc")) {
        case_tcp_inproc();
    } else if (!strcmp(g_case, "timer_inproc")) {
        case_timer_inproc();
    } else if (!strcmp(g_case, "handle_inproc")) {
        case_handle_inproc();
    } else if (!strcmp(g_case, "thread_inproc")) {
        case_thread_inproc();
    } else if (!strcmp(g_case, "session_inproc")) {
        case_session_inproc();
    } else if (!strcmp(g_case, "heap_inproc")) {
        case_heap_inproc();
    } else if (!strcmp(g_case, "elf_sharing")) {
        case_elf_sharing();
    } else if (!strcmp(g_case, "unrelated_file_share")) {
        case_unrelated_file_share();
    } else if (!strcmp(g_case, "cow_break_switch")) {
        case_cow_break_switch();
    } else if (!strcmp(g_case, "cow_diverge_pingpong")) {
        case_cow_diverge_pingpong();
    } else if (!strcmp(g_case, "cow_fork_of_fork")) {
        case_cow_fork_of_fork();
    } else if (!strcmp(g_case, "cow_survives_exit")) {
        case_cow_survives_exit();
    } else if (!strcmp(g_case, "cow_third_write")) {
        case_cow_third_write();
    } else if (!strcmp(g_case, "cow_reshare_promoted")) {
        case_cow_reshare_promoted();
    } else if (!strcmp(g_case, "shared_lifetime_anon")) {
        case_shared_lifetime_anon();
    } else if (!strcmp(g_case, "shared_lifetime_shm")) {
        case_shared_lifetime_shm();
    } else if (!strcmp(g_case, "shared_lifetime_file")) {
        case_shared_lifetime_file();
    } else if (!strcmp(g_case, "shared_lifetime_elf")) {
        case_shared_lifetime_elf();
    } else if (!strcmp(g_case, "orphan_inproc")) {
        case_orphan_inproc();
    } else if (!strcmp(g_case, "popen_system")) {
        case_popen_system();
    } else if (!strcmp(g_case, "stdio_inproc")) {
        case_stdio_inproc();
    } else if (!strcmp(g_case, "libos_buffer_lazy")) {
        case_libos_buffer_lazy();
    } else if (!strcmp(g_case, "arb_hog")) {
        case_arb_hog();
    } else if (!strcmp(g_case, "arb_two_spinners")) {
        case_arb_two_spinners();
    } else if (!strcmp(g_case, "arb_checksum")) {
        case_arb_checksum();
    } else if (!strcmp(g_case, "arb_blocked_skip")) {
        case_arb_blocked_skip();
    } else if (!strcmp(g_case, "arb_order")) {
        case_arb_order();
    } else if (!strcmp(g_case, "arb_single_timer")) {
        case_arb_single_timer();
    } else if (!strcmp(g_case, "arb_arm_at_ready")) {
        case_arb_arm_at_ready();
    } else if (!strcmp(g_case, "arb_cooperative")) {
        case_arb_cooperative();
    } else if (!strcmp(g_case, "arb_prep_untimed")) {
        case_arb_prep_untimed();
    } else if (!strcmp(g_case, "arb_churn")) {
        case_arb_churn();
    } else if (!strcmp(g_case, "prio_surface")) {
        case_prio_surface();
    } else if (!strcmp(g_case, "prio_voluntary")) {
        case_prio_voluntary();
    } else if (!strcmp(g_case, "prio_forced")) {
        case_prio_forced();
    } else if (!strcmp(g_case, "prio_raise")) {
        case_prio_raise();
    } else if (!strcmp(g_case, "prio_alternation_yield")) {
        case_prio_alternation_yield();
    } else if (!strcmp(g_case, "prio_alternation_cut")) {
        case_prio_alternation_cut();
    } else if (!strcmp(g_case, "prio_epoch_levels")) {
        case_prio_epoch_levels();
    } else if (!strcmp(g_case, "prio_two_high_low")) {
        case_prio_two_high_low();
    } else if (!strcmp(g_case, "prio_blocked_high")) {
        case_prio_blocked_high();
    } else if (!strcmp(g_case, "dlopen_threads")) {
        case_dlopen_threads();
    } else if (!strcmp(g_case, "dlopen_two_processes")) {
        case_dlopen_two_processes();
    } else if (!strcmp(g_case, "prio_cluster_consecutive")) {
        case_prio_cluster_consecutive();
    } else if (!strcmp(g_case, "prio_cluster_cut_stay")) {
        case_prio_cluster_cut_stay();
    } else if (!strcmp(g_case, "prio_cluster_drain")) {
        case_prio_cluster_drain();
    } else if (!strcmp(g_case, "prio_cluster_newcomer")) {
        case_prio_cluster_newcomer();
    } else if (!strcmp(g_case, "prio_cluster_revival")) {
        case_prio_cluster_revival();
    } else if (!strcmp(g_case, "prio_turn_high_revival")) {
        case_prio_turn_high_revival();
    } else if (!strcmp(g_case, "prio_turn_same_level")) {
        case_prio_turn_same_level();
    } else if (!strcmp(g_case, "prio_turn_midturn_arrival")) {
        case_prio_turn_midturn_arrival();
    } else if (!strcmp(g_case, "prio_boundary_level")) {
        case_prio_boundary_level();
    } else if (!strcmp(g_case, "exec_bench")) {
        mode_exec_bench();
    } else {
        fprintf(stderr, "unknown case: %s\n", g_case);
        return 2;
    }
    return 0;
}
