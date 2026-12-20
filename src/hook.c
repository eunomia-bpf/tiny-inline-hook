#define _GNU_SOURCE
#include "tiny_inline_hook.h"
#include <errno.h>
#if defined(__linux__) && defined(__x86_64__)
#include <cpuid.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { SLOTS = 64, DEPTH = 64, CODE = 32 };
struct tih_hook {
    unsigned char *target, *entry, *original;
    unsigned char saved[CODE], patch[CODE];
    tih_callback callback;
    void *user;
    size_t length;
    int kind, active;
};
static struct tih_hook hooks[SLOTS];
static unsigned used;
static unsigned char *pool;
static size_t page_size;
/* Hidden symbols are referenced directly by the assembly entry points. */
__attribute__((visibility("hidden"))) unsigned tih_state_size = 512;
__attribute__((visibility("hidden"))) unsigned tih_xsave;
__attribute__((visibility("hidden"))) unsigned tih_mask_lo, tih_mask_hi;
extern void tih_entry(void), tih_return(void);
struct frame { struct tih_hook *hook; uintptr_t pc; };
static _Thread_local struct {
    struct frame frames[DEPTH];
    unsigned depth;
    _Atomic unsigned busy;
} local __attribute__((tls_model("initial-exec")));
_Static_assert(offsetof(tih_context, rsp) == 128, "assembly context size");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal-safe recursion guard");

static int fits32(int64_t d) { return d >= INT32_MIN && d <= INT32_MAX; }
static void put32(unsigned char *p, int64_t d) { int32_t v = (int32_t)d; memcpy(p, &v, 4); }
static void put64(unsigned char *p, uintptr_t v) { memcpy(p, &v, 8); }
static void jump(unsigned char *p, const void *to) {
    p[0] = 0xe9; put32(p + 1, (intptr_t)to - (intptr_t)(p + 5));
}
static void absolute(unsigned char *p, const void *to) {
    memcpy(p, "\xff\x25\0\0\0\0", 6); put64(p + 6, (uintptr_t)to);
}

/* Parse one maps record without stdio, allocation, or an unbounded buffer. */
static uintptr_t hex(const char **s) {
    uintptr_t v = 0;
    while ((**s >= '0' && **s <= '9') || (**s >= 'a' && **s <= 'f')) {
        v = v * 16 + (**s <= '9' ? **s - '0' : **s - 'a' + 10); ++*s;
    }
    return v;
}
static int mapping(uintptr_t address, uintptr_t *end) {
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC), result = -EFAULT;
    if (fd < 0) return -errno;
    char buf[2048], line[128]; size_t n = 0;
    ssize_t count;
    while ((count = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i < count; ++i) {
            if (buf[i] != '\n') { if (n < sizeof(line)-1) line[n++] = buf[i]; continue; }
            line[n] = 0; const char *s = line;
            uintptr_t lo = hex(&s), hi = 0;
            if (*s == '-') { ++s; hi = hex(&s); }
            if (address >= lo && address < hi && *s == ' ') {
                result = !strncmp(s + 1, "r-xp", 4) ? 0 : -ENOTSUP;
                *end = hi; goto done;
            }
            n = 0;
        }
    }
    if (count < 0) result = -errno;
done:
    close(fd); return result;
}

int tih_init(void *near_address) {
    if (!near_address) return -EINVAL;
    if (pool) return 0;
    /* Resolve the errno accessor before any signal/hot-path invocation. */
    volatile int *errno_slot = &errno;
    (void)*errno_slot;
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0 || (ps & (ps - 1))) return -ENOTSUP;
    page_size = (size_t)ps;
    uintptr_t base = (uintptr_t)near_address & ~(uintptr_t)(page_size - 1);
    size_t bytes = SLOTS * page_size;
    /* Bounded near-address search. Existing mappings are never replaced. */
    for (uintptr_t i = 1; i <= 512 && !pool; ++i) {
        uintptr_t distance = i * 0x100000;
        for (int sign = -1; sign <= 1 && !pool; sign += 2) {
            if (sign < 0 && base < distance) continue;
            uintptr_t hint = sign < 0 ? base - distance : base + distance;
            void *p = mmap((void *)hint, bytes, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (p != MAP_FAILED) pool = p;
        }
    }
    if (!pool) return -ENOMEM;
    unsigned a, b, c, d;
    if (__get_cpuid(1, &a, &b, &c, &d) && (c & (1u << 27))) {
        __asm__ volatile("xgetbv" : "=a"(tih_mask_lo), "=d"(tih_mask_hi) : "c"(0));
        __cpuid_count(13, 0, a, b, c, d);
        if (b > 65536) { munmap(pool, bytes); pool = 0; return -ENOTSUP; }
        tih_state_size = b; tih_xsave = 1;
    }
    return 0;
}

/* Deliberately bounded whitelist, not a general-purpose instruction decoder. */
struct insn { unsigned len, disp, relative, short_branch, opcode; };
static int decode(const unsigned char *p, size_t available, struct insn *out) {
    unsigned n = 0, rex = 0, op, modrm = 0, immediate = 0;
    struct insn v = {0};
    if (!available) return -ENOTSUP;
    if (p[n] == 0x66) { /* Only canonical multi-byte NOPs accept this prefix. */
        ++n; if (available < 3 || p[n] != 0x0f || p[n+1] != 0x1f) return -ENOTSUP;
    }
    if (n < available && (p[n] & 0xf0) == 0x40) rex = p[n++];
    if (n >= available) return -ENOTSUP;
    op = p[n++]; v.opcode = op;
    if (op == 0xe8 || op == 0xe9 || op == 0xeb || (op >= 0x70 && op <= 0x7f)) {
        if (rex || n != 1) return -ENOTSUP;
        v.relative = 1; v.disp = n;
        v.short_branch = (op == 0xeb || op < 0x80);
        n += v.short_branch ? 1 : 4;
    } else if (op == 0x0f) {
        if (n >= available) return -ENOTSUP;
        unsigned second = p[n++];
        if (second >= 0x80 && second <= 0x8f && n == 2) {
            v.relative = 1; v.disp = n; n += 4;
        } else if (second == 0x1f || second == 0xb6 || second == 0xb7 ||
                   second == 0xbe || second == 0xbf) modrm = 1;
        else return -ENOTSUP;
    } else if ((op >= 0x50 && op <= 0x5f) || op == 0x90) {
        if (op == 0x90 && rex) return -ENOTSUP;
    } else if (op >= 0xb8 && op <= 0xbf) n += (rex & 8) ? 8 : 4;
    else if (op == 0x68 || op == 0x6a) n += op == 0x68 ? 4 : 1;
    else {
        switch (op) {
        case 0x89: case 0x8b: case 0x8d: case 0x01: case 0x03:
        case 0x29: case 0x2b: case 0x31: case 0x33: case 0x39: case 0x3b: case 0x85:
            modrm = 1; break;
        case 0x81: case 0x83: case 0xc7:
            modrm = 1; immediate = op == 0x83 ? 1 : 4; break;
        default: return -ENOTSUP;
        }
    }
    if (modrm) {
        if (n >= available) return -ENOTSUP;
        unsigned m = p[n++], mode = m >> 6, rm = m & 7, group = (m >> 3) & 7;
        if ((op == 0xc7 && group) || (op == 0x0f && p[n-2] == 0x1f && group) ||
            (op == 0x8d && mode == 3)) return -ENOTSUP;
        if (mode != 3 && rm == 4) {
            if (n >= available) return -ENOTSUP;
            unsigned sib = p[n++]; if (!mode && (sib & 7) == 5) n += 4;
        }
        if (!mode && rm == 5) { v.disp = n; n += 4; }
        if (mode == 1) ++n;
        if (mode == 2) n += 4;
        n += immediate;
    }
    if (n > available || n > 15) return -ENOTSUP;
    v.len = n; *out = v; return 0;
}

static int relocate(struct tih_hook *h, size_t available) {
    struct insn list[CODE]; unsigned count = 0, consumed = 0, emitted = 4;
    memcpy(h->original, "\xf3\x0f\x1e\xfa", 4);
    while (consumed < 5) {
        struct insn *v = &list[count++];
        if (decode(h->target + consumed, available - consumed, v)) return -ENOTSUP;
        consumed += v->len;
        if (consumed > CODE) return -ENOTSUP;
    }
    unsigned offset = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct insn *v = &list[i];
        unsigned char *src = h->target + offset, *dst = h->original + emitted;
        unsigned length = v->short_branch ? (v->opcode == 0xeb ? 5 : 6) : v->len;
        memcpy(dst, src, v->len);
        if (v->disp) {
            int32_t old;
            if (v->short_branch) old = (int8_t)src[v->disp];
            else memcpy(&old, src + v->disp, 4);
            uintptr_t destination = (uintptr_t)(src + v->len) + old;
            if (destination >= (uintptr_t)h->target &&
                destination < (uintptr_t)(h->target + consumed)) return -ENOTSUP;
            /* A call-to-next-instruction exposes its original PC. */
            if (v->opcode == 0xe8 && !old) return -ENOTSUP;
            int64_t delta = (intptr_t)destination - (intptr_t)(dst + length);
            if (!fits32(delta)) return -ENOTSUP;
            unsigned displacement = v->disp;
            if (v->short_branch) {
                if (v->opcode == 0xeb) { dst[0] = 0xe9; displacement = 1; }
                else { dst[0] = 0x0f; dst[1] = 0x80 | (v->opcode & 15); displacement = 2; }
            }
            put32(dst + displacement, delta);
        }
        offset += v->len; emitted += length;
    }
    if (!fits32((intptr_t)(h->target + consumed) - (intptr_t)(h->original + emitted + 5))) return -ENOTSUP;
    jump(h->original + emitted, h->target + consumed);
    h->length = consumed; memcpy(h->saved, h->target, consumed);
    memset(h->patch, 0x90, consumed);
    h->patch[0] = 0xe9;
    put32(h->patch + 1, (intptr_t)h->entry - (intptr_t)(h->target + 5));
    return 0;
}

static int write_target(struct tih_hook *h, const unsigned char *bytes,
                        const unsigned char *rollback) {
    uintptr_t lo = (uintptr_t)h->target & ~(uintptr_t)(page_size - 1);
    size_t length = ((uintptr_t)h->target + h->length - lo + page_size - 1) & ~(page_size - 1);
    if (mprotect((void *)lo, length, PROT_READ | PROT_WRITE)) return -errno;
    memcpy(h->target, bytes, h->length);
    if (!mprotect((void *)lo, length, PROT_READ | PROT_EXEC)) return 0;
    int error = -errno;
    memcpy(h->target, rollback, h->length);
    /* If even rollback permissions fail, surface the failure; never terminate. */
    if (mprotect((void *)lo, length, PROT_READ | PROT_EXEC)) return -EACCES;
    return error;
}

static int attach(void *target, tih_callback cb, void *user, void *replacement,
                  int kind, void **original, tih_hook **out) {
    if (!target || !out || (!replacement && !cb) || (kind == 3 && !original)) return -EINVAL;
    if (kind == 2) {
        unsigned long status = 0;
        /* Return-address substitution is incompatible with active shadow stacks. */
        if (syscall(SYS_arch_prctl, 0x5005, &status) == 0 && (status & 1)) return -ENOTSUP;
    }
    uintptr_t end = 0; int result = mapping((uintptr_t)target, &end);
    if (result) return result;
    unsigned char *p = target;
    if (end - (uintptr_t)p >= 4 && !memcmp(p, "\xf3\x0f\x1e\xfa", 4)) p += 4;
    for (unsigned i = 0; i < used; ++i)
        if (hooks[i].active && (uintptr_t)p < (uintptr_t)hooks[i].target + hooks[i].length &&
            (uintptr_t)p + CODE > (uintptr_t)hooks[i].target) return -EBUSY;
    if ((result = tih_init(target))) return result;
    if (used == SLOTS) return -ENOSPC;
    struct tih_hook candidate = { .target = p, .entry = pool + used * page_size,
        .callback = cb, .user = user, .kind = kind };
    candidate.original = candidate.entry + 64;
    if (!fits32((intptr_t)candidate.entry - (intptr_t)(p + 5))) return -ENOTSUP;
    if ((result = relocate(&candidate, end - (uintptr_t)p))) return result;
    if (kind == 3) {
        memcpy(candidate.entry, "\xf3\x0f\x1e\xfa", 4);
        absolute(candidate.entry + 4, replacement);
    } else {
        /* ENDBR; reserve red zone + destination slot; save r11; load metadata. */
        memcpy(candidate.entry, "\xf3\x0f\x1e\xfa\x48\x8d\xa4\x24\x78\xff\xff\xff\x41\x53\x49\xbb", 16);
        put64(candidate.entry + 16, (uintptr_t)&hooks[used]);
        absolute(candidate.entry + 24, tih_entry);
    }
    if (mprotect(candidate.entry, page_size, PROT_READ | PROT_EXEC)) return -errno;
    struct tih_hook *h = &hooks[used++]; *h = candidate;
    if ((result = write_target(h, h->patch, h->saved))) return result;
    h->active = 1;
    if (original) *original = h->original;
    *out = h; return 0;
}
int attach_uprobe(void *t, tih_callback cb, void *u, tih_hook **h) {
    return attach(t, cb, u, 0, 1, 0, h);
}
int attach_uretprobe(void *t, tih_callback cb, void *u, tih_hook **h) {
    return attach(t, cb, u, 0, 2, 0, h);
}
int attach_replace(void *t, void *r, void **o, tih_hook **h) {
    if (!r) return -EINVAL;
    return attach(t, 0, 0, r, 3, o, h);
}
int detach(tih_hook *h) {
    unsigned i = 0;
    while (i < used && h != &hooks[i]) ++i;
    if (i == used) return -EINVAL;
    if (!h->active) return -ENOENT;
    if (memcmp(h->target, h->patch, h->length)) return -EBUSY;
    int result = write_target(h, h->saved, h->patch);
    if (!result) h->active = 0;
    return result;
}

static void callback(struct tih_hook *h, tih_context *c) {
    int saved = errno;
    h->callback(c, h->user);
    errno = saved;
}
__attribute__((visibility("hidden")))
void *tih_enter(struct tih_hook *h, tih_context *c) {
    c->rsp = (uintptr_t)c + 264;
    if (!atomic_exchange_explicit(&local.busy, 1, memory_order_acquire)) {
        if (h->kind == 1) callback(h, c);
        else if (local.depth < DEPTH) {
            uintptr_t *pc = tih_stack(c);
            local.frames[local.depth++] = (struct frame){h, *pc};
            *pc = (uintptr_t)tih_return;
        }
        atomic_store_explicit(&local.busy, 0, memory_order_release);
    }
    return h->original;
}
__attribute__((visibility("hidden")))
void *tih_leave(tih_context *c) {
    c->rsp = (uintptr_t)c + 272;
    atomic_exchange_explicit(&local.busy, 1, memory_order_acquire);
    struct frame f = local.frames[--local.depth];
    callback(f.hook, c);
    atomic_store_explicit(&local.busy, 0, memory_order_release);
    return (void *)f.pc;
}
#else
int tih_init(void *p) { (void)p; return -ENOTSUP; }
int attach_uprobe(void *t, tih_callback c, void *u, tih_hook **h) {
    (void)t; (void)c; (void)u; (void)h; return -ENOTSUP;
}
int attach_uretprobe(void *t, tih_callback c, void *u, tih_hook **h) {
    return attach_uprobe(t,c,u,h);
}
int attach_replace(void *t, void *r, void **o, tih_hook **h) {
    (void)t; (void)r; (void)o; (void)h; return -ENOTSUP;
}
int detach(tih_hook *h) { (void)h; return -ENOTSUP; }
#endif
