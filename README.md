# tiny-inline-hook

Minimal inline instrumentation with a C ABI and no third-party runtime
dependencies. Version 0.1 implements Linux x86_64 System V entry probes,
return probes, and function replacement. ARM64 and other architectures currently
return `-ENOTSUP`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

```c
#include <tiny_inline_hook.h>

static void on_entry(tih_context *ctx, void *user) {
    unsigned long *last_argument = user;
    *last_argument = ctx->rdi;
}

/* During application startup, before concurrent execution of target: */
tih_hook *hook;
unsigned long last_argument;
int status = attach_uprobe(target, on_entry, &last_argument, &hook);
if (status == -ENOTSUP) {
    /* Let the caller select its trap backend. */
}
/* After establishing target quiescence again: detach(hook). */
```

Include `<errno.h>` when using errno constants. Management calls return zero or
a negative errno. Failed attachments leave output pointers and target bytes
unchanged, subject to the permission-restoration limitation below. `attach_replace`
also returns a callable original-function pointer. `attach_uretprobe` callbacks
can inspect or change the integer return value in `ctx->rax`.

## Execution contract

Attach, detach, and initialization require external serialization and quiescence
of the affected executable pages, including the patching caller. Use startup
installation or an application-provided safe point. This prototype does not
provide concurrent live patching, thread suspension, signal-handler installation,
or atomic multi-instruction patch guarantees. Executing management code on the
page being patched is unsupported. Initialize before installing allocator hooks.
Only one active hook per target entry is supported; a duplicate returns `-EBUSY`.

The hook path saves GPRs, flags, the 128-byte red zone, and enabled extended CPU
state using XSAVE/XRSTOR, with FXSAVE/FXRSTOR on older CPUs. It has no allocations,
system calls, stdio, TLS resolver, or waiting locks. The per-thread recursion guard
uses a lock-free atomic exchange. Callback recursion and signal reentry during
callback/return-stack bookkeeping bypass instrumentation. Other signal-handler
hits can run callbacks: callbacks must themselves be async-signal-safe. Callback
errno changes are restored. Provision enough thread/alternate signal stack space
for the CPU's enabled XSAVE state (up to 64 KiB) plus callback stack use.

Return tracking uses 64 fixed frames per thread. Deeper calls execute normally
without a return callback. Normal LIFO returns are required: exceptions, nonlocal
jumps, stack switching, cancellation, and unwinding through return probes are
unsupported. Assembly includes frame metadata, but dynamically generated code
has no registered unwind table. Active hardware shadow stacks reject return
probes with `-ENOTSUP`. Replacements must obey the original calling convention
and be valid indirect-branch targets when indirect-branch enforcement is active.

## Conservative patching and lifetime

Leading `endbr64` is preserved. A bounded whitelist handles common push/move/
arithmetic prologues, RIP-relative memory operands, relative calls, and relative
branches, widening short branches when needed. Internal branch/data references,
call-to-next-instruction, unknown encodings, VEX/EVEX instructions, early returns,
and out-of-range relocations return `-ENOTSUP`. This is intentionally not a full
instruction decoder. Targets must be valid function entries in private RX maps.

A single near-address pool is reserved with `mmap` on initialization. Each hook
uses one page, prepared RW and sealed RX before publication. The original entry
is patched with a 5-byte relative jump plus instruction-boundary NOP padding;
targets outside the pool's relative range are unsupported. Target pages transition
RX → RW → RX; no RWX mapping is requested. If restoring execute permissions fails,
the original bytes are restored and permissions retried. A repeated OS failure
returns `-EACCES` and may leave that page non-executable; the caller must resolve
the permission failure before resuming affected code.

Detach restores original bytes but retains metadata and executable pages for the
process lifetime. In-flight return callbacks and returned original-function
pointers remain valid. Callback code/user data and target modules must remain
alive until all such references are drained. There is no reuse or unmap on detach;
64 successful trampoline publications exhaust the pool with `-ENOSPC`. Failed
target writes after trampoline publication also consume a slot. This bounded
retention avoids reclamation races without adding a hot-path counter or lock.

This is a standalone prototype for [the instrumentation backend work](https://github.com/eunomia-bpf/bpftime/issues/1419).
Integration, ARM64 implementation, general live patching, decoder corpus checking,
formal verification, and workload benchmarks remain future work.
