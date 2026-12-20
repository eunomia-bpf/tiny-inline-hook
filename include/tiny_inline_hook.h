#ifndef TINY_INLINE_HOOK_H
#define TINY_INLINE_HOOK_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

typedef struct tih_hook tih_hook;
/* System V integer registers at entry/return; rsp is obtained via tih_stack().
 * Editing fields changes the resumed register state. SIMD state is preserved
 * separately and is not exposed. Do not change stack/frame registers. */
typedef struct tih_context {
    uint64_t r15, r14, r13, r12, rbp, rbx, r10, r9, r8;
    uint64_t rdi, rsi, rdx, rcx, rax, rflags, r11;
    uint64_t rsp; /* Read-only snapshot. */
} tih_context;
typedef void (*tih_callback)(tih_context *, void *);

/* Management calls require external serialization and target quiescence.
 * Initialize before installing allocator hooks or entering signal handlers.
 * All functions return 0 or a negative errno; unsupported inputs are unchanged.
 * Linux x86_64 only in v0.1; other architectures return -ENOTSUP. */
int tih_init(void *near_address);
int attach_uprobe(void *target, tih_callback callback, void *user, tih_hook **out);
int attach_uretprobe(void *target, tih_callback callback, void *user, tih_hook **out);
int attach_replace(void *target, void *replacement, void **original, tih_hook **out);
int detach(tih_hook *hook);
/* At entry this points at the caller's return address; at return it points just
 * past it. Callback storage is valid only during the callback. */
static inline void *tih_stack(tih_context *c) { return (void *)(uintptr_t)c->rsp; }

#ifdef __cplusplus
}
#endif
#endif
