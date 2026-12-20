#define _GNU_SOURCE
#include "tiny_inline_hook.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

extern long target_add(long, long), target_rip(long), target_call(long);
extern long target_branch(long), target_jump(void), target_bad(void);
extern long target_recurse(long), target_preserve(void), test_machine(void);
extern long target_internal(void), target_getpc(void), target_park(void);
static _Atomic unsigned hits;
static volatile sig_atomic_t signal_hits;
static unsigned groups;
static _Atomic unsigned parked, resume;
long wait_body(void) {
    atomic_store(&parked, 1);
    while (!atomic_load(&resume)) sched_yield();
    return 23;
}
static void *park_thread(void *arg) {
    (void)arg; assert(target_park() == 23); return 0;
}
static void count(tih_context *c, void *user) {
    (void)c; assert(user == &hits);
    atomic_fetch_add(&hits, 1); errno = ERANGE;
    __asm__ volatile("pxor %%xmm0, %%xmm0" ::: "xmm0");
}
static void change_arg(tih_context *c, void *user) {
    count(c, user); assert(c->rdi == 3 && c->rsi == 4); c->rdi = 10;
}
static void change_return(tih_context *c, void *user) {
    count(c, user); assert(c->rax == 7); c->rax = 70;
}
static void reenter(tih_context *c, void *user) {
    count(c, user); assert(target_add(2, 5) == 7);
}
static long replacement(long a, long b) { return a * b; }
static void *thread_main(void *arg) {
    (void)arg;
    for (int i = 0; i < 1000; ++i) { errno = EDOM; assert(target_add(3, 4) == 7); assert(errno == EDOM); }
    return 0;
}
static void signal_handler(int sig) {
    (void)sig; if (target_add(1, 2) == 3) ++signal_hits;
}
static void interrupt_callback(tih_context *c, void *user) {
    count(c, user); raise(SIGUSR1);
}
static void pass(const char *name) { ++groups; printf("PASS %s\n", name); }

int main(void) {
    tih_hook *h, *unchanged = (void *)1;
    void *original;
    unsigned char saved[32]; memcpy(saved, (void *)target_add, sizeof(saved));
    assert(tih_init((void *)target_add) == 0);
    assert(tih_init((void *)target_add) == 0);
    assert(attach_uprobe(0, count, &hits, &h) == -EINVAL);
    assert(attach_uprobe((void *)target_add, 0, &hits, &h) == -EINVAL);
    assert(attach_replace((void *)target_add, (void *)replacement, 0, &h) == -EINVAL);
    assert(detach(0) == -EINVAL);
    pass("management errors");

    assert(attach_uprobe((void *)target_add, change_arg, &hits, &h) == 0);
    assert(!memcmp((void *)target_add, saved, 4));
    errno = EDOM; assert(target_add(3, 4) == 14); assert(errno == EDOM);
    assert(hits == 1);
    assert(attach_uprobe((void *)target_add, count, &hits, &unchanged) == -EBUSY);
    assert(unchanged == (void *)1);
    assert(detach(h) == 0); assert(detach(h) == -ENOENT);
    assert(!memcmp((void *)target_add, saved, sizeof(saved)));
    assert(target_add(3, 4) == 7);
    pass("uprobe, arguments, errno, ENDBR64 and byte-exact detach");

    hits = 0;
    assert(attach_uretprobe((void *)target_add, change_return, &hits, &h) == 0);
    errno = EDOM; assert(target_add(3, 4) == 70); assert(errno == EDOM);
    assert(hits == 1); assert(detach(h) == 0);
    pass("uretprobe and return override");

    assert(attach_replace((void *)target_add, (void *)replacement, &original, &h) == 0);
    assert(target_add(3, 4) == 12);
    assert(((long (*)(long,long))original)(3,4) == 7);
    assert(detach(h) == 0); assert(target_add(3, 4) == 7);
    assert(((long (*)(long,long))original)(3,4) == 7);
    pass("replace and retained original trampoline");

    assert(attach_uprobe((void *)target_rip, count, &hits, &h) == 0);
    assert(target_rip(3) == 45); assert(detach(h) == 0);
    assert(attach_uprobe((void *)target_call, count, &hits, &h) == 0);
    assert(target_call(3) == 45); assert(detach(h) == 0);
    assert(attach_uprobe((void *)target_branch, count, &hits, &h) == 0);
    assert(target_branch(0) == 9 && target_branch(1) == 7); assert(detach(h) == 0);
    assert(attach_uprobe((void *)target_jump, count, &hits, &h) == 0);
    assert(target_jump() == 17); assert(detach(h) == 0);
    pass("RIP-relative load, call, short conditional and unconditional branches");

    memcpy(saved, (void *)target_bad, 8);
    assert(attach_uprobe((void *)target_bad, count, &hits, &unchanged) == -ENOTSUP);
    assert(!memcmp(saved, (void *)target_bad, 8) && unchanged == (void *)1);
    assert(attach_uprobe((void *)target_internal, count, &hits, &unchanged) == -ENOTSUP);
    assert(attach_uprobe((void *)target_getpc, count, &hits, &unchanged) == -ENOTSUP);
    long ps = sysconf(_SC_PAGESIZE);
    unsigned char *edge = mmap(0, (size_t)ps * 2, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(edge != MAP_FAILED);
    assert(mprotect(edge, (size_t)ps, PROT_READ | PROT_WRITE) == 0);
    edge[ps-1] = 0x90;
    assert(mprotect(edge, (size_t)ps, PROT_READ | PROT_EXEC) == 0);
    assert(attach_uprobe(edge+ps-1, count, &hits, &unchanged) == -ENOTSUP);
    assert(edge[ps-1] == 0x90 && unchanged == (void *)1);
    assert(munmap(edge, (size_t)ps*2) == 0);
    pass("ENOTSUP fallback preserves bytes and output, including mapping boundary");

    hits = 0;
    assert(attach_uprobe((void *)target_preserve, count, &hits, &h) == 0);
    assert(test_machine() == 1); assert(detach(h) == 0);
    assert(attach_uretprobe((void *)target_preserve, count, &hits, &h) == 0);
    assert(test_machine() == 1); assert(detach(h) == 0);
    pass("GPR, flags, SIMD and 128-byte red zone on entry and return");

    hits = 0;
    assert(attach_uretprobe((void *)target_recurse, count, &hits, &h) == 0);
    assert(target_recurse(80) == 80); assert(hits == 64); assert(detach(h) == 0);
    pass("bounded return stack with overflow bypass");

    hits = 0;
    assert(attach_uprobe((void *)target_add, reenter, &hits, &h) == 0);
    assert(target_add(3, 4) == 7 && hits == 1); assert(detach(h) == 0);
    pass("callback recursion suppression");

    hits = 0;
    assert(attach_uretprobe((void *)target_add, count, &hits, &h) == 0);
    pthread_t threads[4];
    for (unsigned i = 0; i < 4; ++i) assert(pthread_create(&threads[i], 0, thread_main, 0) == 0);
    for (unsigned i = 0; i < 4; ++i) assert(pthread_join(threads[i], 0) == 0);
    assert(hits == 4000); assert(detach(h) == 0);
    pass("four-thread return state and errno isolation");

    struct sigaction sa = { .sa_handler = signal_handler };
    sigemptyset(&sa.sa_mask); assert(sigaction(SIGUSR1, &sa, 0) == 0);
    hits = 0;
    assert(attach_uprobe((void *)target_add, interrupt_callback, &hits, &h) == 0);
    assert(target_add(3, 4) == 7 && signal_hits == 1 && hits == 1);
    assert(detach(h) == 0);
    pass("signal reentry bypass");

    hits = 0;
    assert(attach_uretprobe((void *)target_park, count, &hits, &h) == 0);
    pthread_t worker; assert(pthread_create(&worker, 0, park_thread, 0) == 0);
    while (!atomic_load(&parked)) sched_yield();
    /* Worker is parked on a different page until detach completes. */
    assert(detach(h) == 0); atomic_store(&resume, 1);
    assert(pthread_join(worker, 0) == 0 && hits == 1);
    pass("detach with a parked in-flight return");

    assert(attach_uretprobe((void *)target_add, count, &hits, &h) == 0);
    pid_t child = fork(); assert(child >= 0);
    if (!child) _exit(target_add(3, 4) == 7 ? 0 : 1);
    int status; assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(target_add(3, 4) == 7); assert(detach(h) == 0);
    pass("fork after attachment");

    unsigned publications = 0;
    for (;;) {
        unchanged = (void *)1;
        int result = attach_uprobe((void *)target_add, count, &hits, &unchanged);
        if (result) { assert(result == -ENOSPC && unchanged == (void *)1); break; }
        ++publications; assert(detach(unchanged) == 0);
    }
    assert(publications > 0 && publications < 64);
    assert(target_add(3, 4) == 7);
    assert(((long (*)(long,long))original)(3,4) == 7);
    pass("bounded pool exhaustion and persistent original trampoline");
    printf("%u/%u groups passed\n", groups, groups);
    return 0;
}
