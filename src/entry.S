.text
.hidden tih_entry, tih_return, tih_enter, tih_leave
.hidden tih_state_size, tih_xsave, tih_mask_lo, tih_mask_hi

.macro restore reg
    popq %\reg
    .cfi_adjust_cfa_offset -8
    .cfi_restore %\reg
.endm

/* The generated entry stub reserves 136 bytes below rsp and pushes r11.
 * All original red-zone bytes are untouched. The spare slot holds the resume PC.
 * Context fields match the push order below. */
.macro bridge name, callee, entry
.globl \name
.type \name,@function
\name:
    .cfi_startproc
    endbr64
.if !\entry
    leaq -144(%rsp), %rsp
    pushq %r11
.endif
    .cfi_def_cfa %rsp, (152 + 8 * (1 - \entry))
    pushfq
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    .cfi_def_cfa_offset (272 + 8 * (1 - \entry))
    movq %rsp, %r12
    .cfi_def_cfa %r12, (272 + 8 * (1 - \entry))
    .cfi_offset %rbx, (-232 - 8 * (1 - \entry))
    .cfi_offset %rbp, (-240 - 8 * (1 - \entry))
    .cfi_offset %r12, (-248 - 8 * (1 - \entry))
    .cfi_offset %r13, (-256 - 8 * (1 - \entry))
    .cfi_offset %r14, (-264 - 8 * (1 - \entry))
    .cfi_offset %r15, (-272 - 8 * (1 - \entry))
    movl tih_state_size(%rip), %eax
    subq %rax, %rsp
    subq $63, %rsp
    andq $-64, %rsp
    cmpl $0, tih_xsave(%rip)
    je 1f
    /* XSAVE preserves reserved header fields: initialize them for XRSTOR. */
    movq $0, 512(%rsp)
    movq $0, 520(%rsp)
    movq $0, 528(%rsp)
    movq $0, 536(%rsp)
    movq $0, 544(%rsp)
    movq $0, 552(%rsp)
    movq $0, 560(%rsp)
    movq $0, 568(%rsp)
    movl tih_mask_lo(%rip), %eax
    movl tih_mask_hi(%rip), %edx
    xsave64 (%rsp)
    jmp 2f
1:  fxsave64 (%rsp)
2:
    cld
.if \entry
    movq %r11, %rdi
    movq %r12, %rsi
.else
    movq %r12, %rdi
.endif
    call \callee
    movq %rax, 128(%r12)
    cmpl $0, tih_xsave(%rip)
    je 3f
    movl tih_mask_lo(%rip), %eax
    movl tih_mask_hi(%rip), %edx
    xrstor64 (%rsp)
    jmp 4f
3:  fxrstor64 (%rsp)
4:
    movq %r12, %rsp
    .cfi_def_cfa %rsp, (272 + 8 * (1 - \entry))
    restore r15
    restore r14
    restore r13
    restore r12
    restore rbp
    restore rbx
    restore r10
    restore r9
    restore r8
    restore rdi
    restore rsi
    restore rdx
    restore rcx
    restore rax
    popfq
    .cfi_adjust_cfa_offset -8
    restore r11
    leaq (136 + 8 * (1 - \entry))(%rsp), %rsp
    .cfi_def_cfa %rsp, 8
.if \entry
    jmp *-136(%rsp)
.else
    /* A real return does not require an indirect-branch landing pad at the
     * caller's continuation. This writes only the consumed return-address slot. */
    pushq -144(%rsp)
    .cfi_adjust_cfa_offset 8
    ret
.endif
    .cfi_endproc
.size \name, .-\name
.endm
bridge tih_entry, tih_enter, 1
bridge tih_return, tih_leave, 0
.section .note.GNU-stack,"",@progbits
