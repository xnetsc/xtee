/* Test DSO for the dlopen cases in inproc_test.c. Built beside the
 * test binary as libinproc_probe.so and mounted at /libinproc_probe.so
 * by the test manifest. */
static int g_bump;

int probe_answer(void) {
    return 42;
}

int probe_bump(void) {
    return ++g_bump;
}
