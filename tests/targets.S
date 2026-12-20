.text
/* Isolate patch targets from executing management code at page granularity. */
.p2align 12
.macro function name
.globl \name
.type \name,@function
\name:
    endbr64
.endm
function target_add
    pushq %rbp
    movq %rsp,%rbp
    leaq (%rdi,%rsi),%rax
    popq %rbp
    ret
function target_rip
    movq constant(%rip),%rax
    addq %rdi,%rax
    ret
function target_call
    call helper
    addq %rdi,%rax
    ret
helper:
    movq $42,%rax
    ret
function target_branch
    testl %edi,%edi
    jz zero
    nop
    movl $7,%eax
    ret
zero:
    movl $9,%eax
    ret
function target_jump
    jmp jumped
    nop
    nop
    nop
jumped:
    movl $17,%eax
    ret
function target_bad
    ud2
    ret
function target_internal
    jmp 1f
1:  nop
    nop
    nop
    ret
function target_getpc
    call 1f
1:  popq %rax
    ret
function target_park
    pushq %rbp
    movq %rsp,%rbp
    call wait_body
    popq %rbp
    ret
function target_recurse
    pushq %rbp
    movq %rsp,%rbp
    pushq %rbx
    subq $8,%rsp
    movq %rdi,%rbx
    testq %rdi,%rdi
    jz done
    subq $1,%rdi
    call target_recurse
done:
    movq %rbx,%rax
    addq $8,%rsp
    popq %rbx
    popq %rbp
    ret
function target_preserve
    .rept 5
    nop
    .endr
    ret

function test_machine
    subq $8,%rsp
    movabsq $0x123456789abcdef0,%rax
    movq %rax,-136(%rsp)
    movq %rax,%r11
    movq %rax,%r10
    movq %rax,%xmm0
    stc
    call target_preserve
    jnc failed
    cmpq %rax,%r11
    jne failed
    cmpq %rax,%r10
    jne failed
    movq %xmm0,%rdx
    cmpq %rax,%rdx
    jne failed
    cmpq %rax,-136(%rsp)
    jne failed
    movl $1,%eax
    jmp finish
failed:
    xorl %eax,%eax
finish:
    addq $8,%rsp
    ret
.p2align 12
.section .rodata
.p2align 3
constant: .quad 42
.section .note.GNU-stack,"",@progbits
