; System V AMD64 <-> Microsoft x64 ABI Thunks & Darwin chkstk Probe
; Assembled by MASM64 (ml64.exe) for Windows x64 hosts running unmodified x86_64 Mach-O slices.

EXTERN sensibility_shim_dispatch : PROC

.code

; void sensibility_sysv_invoke(SysVCallFrame* frame)
; MS x64 arg: RCX = SysVCallFrame*
sensibility_sysv_invoke PROC
    push rbp
    mov rbp, rsp
    push rbx
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0A8h

    ; Save MS x64 callee-saved XMM registers and MXCSR (rsp is 16-byte aligned here: 7*8 + 0A8h = 0E0h)
    movdqu xmmword ptr [rsp + 000h], xmm6
    movdqu xmmword ptr [rsp + 010h], xmm7
    movdqu xmmword ptr [rsp + 020h], xmm8
    movdqu xmmword ptr [rsp + 030h], xmm9
    movdqu xmmword ptr [rsp + 040h], xmm10
    movdqu xmmword ptr [rsp + 050h], xmm11
    movdqu xmmword ptr [rsp + 060h], xmm12
    movdqu xmmword ptr [rsp + 070h], xmm13
    movdqu xmmword ptr [rsp + 080h], xmm14
    movdqu xmmword ptr [rsp + 090h], xmm15
    stmxcsr dword ptr [rsp + 0A0h]

    mov r12, rcx                        ; r12 = SysVCallFrame* (callee-saved across SysV calls)

    ; Optional System V stack arguments ([r12 + 0x38] count, [r12 + 0x40] qwords)
    mov r13, qword ptr [r12 + 038h]
    test r13, r13
    jz sysv_no_stack_args
    test r13, 1
    jz sysv_push_loop_init
    sub rsp, 8                          ; preserve 16-byte alignment before CALL
sysv_push_loop_init:
    mov r14, r13
sysv_push_loop:
    dec r14
    mov rax, qword ptr [r12 + r14 * 8 + 040h]
    push rax
    test r14, r14
    jnz sysv_push_loop

sysv_no_stack_args:
    ; Load System V XMM0..XMM7 arguments
    movdqu xmm0, xmmword ptr [r12 + 0A0h]
    movdqu xmm1, xmmword ptr [r12 + 0B0h]
    movdqu xmm2, xmmword ptr [r12 + 0C0h]
    movdqu xmm3, xmmword ptr [r12 + 0D0h]
    movdqu xmm4, xmmword ptr [r12 + 0E0h]
    movdqu xmm5, xmmword ptr [r12 + 0F0h]
    movdqu xmm6, xmmword ptr [r12 + 100h]
    movdqu xmm7, xmmword ptr [r12 + 110h]

    ; Load System V integer arguments
    mov rdi, qword ptr [r12 + 008h]
    mov rsi, qword ptr [r12 + 010h]
    mov rdx, qword ptr [r12 + 018h]
    mov rcx, qword ptr [r12 + 020h]
    mov r8,  qword ptr [r12 + 028h]
    mov r9,  qword ptr [r12 + 030h]

    mov eax, 8                          ; max XMM varargs count
    call qword ptr [r12]                ; call SysV target_fn

    ; Drop any pushed stack arguments cleanly back to saved XMM/MXCSR frame ([rbp - 0E0h])
    lea rsp, [rbp - 0E0h]

    ; Store System V return values
    mov qword ptr [r12 + 120h], rax
    mov qword ptr [r12 + 128h], rdx
    movdqu xmmword ptr [r12 + 130h], xmm0
    movdqu xmmword ptr [r12 + 140h], xmm1

    ; Restore MS x64 callee-saved MXCSR and XMM6..XMM15
    ldmxcsr dword ptr [rsp + 0A0h]
    movdqu xmm6,  xmmword ptr [rsp + 000h]
    movdqu xmm7,  xmmword ptr [rsp + 010h]
    movdqu xmm8,  xmmword ptr [rsp + 020h]
    movdqu xmm9,  xmmword ptr [rsp + 030h]
    movdqu xmm10, xmmword ptr [rsp + 040h]
    movdqu xmm11, xmmword ptr [rsp + 050h]
    movdqu xmm12, xmmword ptr [rsp + 060h]
    movdqu xmm13, xmmword ptr [rsp + 070h]
    movdqu xmm14, xmmword ptr [rsp + 080h]
    movdqu xmm15, xmmword ptr [rsp + 090h]

    add rsp, 0A8h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    pop rbx
    pop rbp
    ret
sensibility_sysv_invoke ENDP

; Entered from JIT per-import thunk: r10d = import_id, System V args live in registers/stack.
sensibility_sysv_import_entry PROC
    push rbp
    mov rbp, rsp
    sub rsp, 110h                       ; 0xF0 SysVImportContext + 0x20 MS x64 shadow space (16-aligned)

    ; SysVImportContext starts at [rbp - 0F0h]
    mov qword ptr [rbp - 0F0h + 000h], rdi
    mov qword ptr [rbp - 0F0h + 008h], rsi
    mov qword ptr [rbp - 0F0h + 010h], rdx
    mov qword ptr [rbp - 0F0h + 018h], rcx
    mov qword ptr [rbp - 0F0h + 020h], r8
    mov qword ptr [rbp - 0F0h + 028h], r9
    lea rax, [rbp + 010h]               ; caller's 7th+ stack arguments
    mov qword ptr [rbp - 0F0h + 030h], rax

    xor eax, eax
    mov qword ptr [rbp - 0F0h + 038h], rax
    mov qword ptr [rbp - 0F0h + 040h], rax
    mov qword ptr [rbp - 0F0h + 048h], rax
    movdqu xmmword ptr [rbp - 0F0h + 050h], xmm0
    movdqu xmmword ptr [rbp - 0F0h + 060h], xmm1
    movdqu xmmword ptr [rbp - 0F0h + 070h], xmm2
    movdqu xmmword ptr [rbp - 0F0h + 080h], xmm3
    movdqu xmmword ptr [rbp - 0F0h + 090h], xmm4
    movdqu xmmword ptr [rbp - 0F0h + 0A0h], xmm5
    movdqu xmmword ptr [rbp - 0F0h + 0B0h], xmm6
    movdqu xmmword ptr [rbp - 0F0h + 0C0h], xmm7
    pxor xmm0, xmm0
    movdqu xmmword ptr [rbp - 0F0h + 0D0h], xmm0
    movdqu xmmword ptr [rbp - 0F0h + 0E0h], xmm0

    ; MS x64 call: sensibility_shim_dispatch(uint32_t import_id [ecx], SysVImportContext* ctx [rdx])
    mov ecx, r10d
    lea rdx, [rbp - 0F0h]
    call sensibility_shim_dispatch

    ; Restore System V return registers from SysVImportContext
    mov rax, qword ptr [rbp - 0F0h + 038h]
    mov rdx, qword ptr [rbp - 0F0h + 040h]
    movdqu xmm0, xmmword ptr [rbp - 0F0h + 0D0h]
    movdqu xmm1, xmmword ptr [rbp - 0F0h + 0E0h]

    mov rsp, rbp
    pop rbp
    ret
sensibility_sysv_import_entry ENDP

; Darwin ____chkstk_darwin custom ABI: RAX = allocation size; probes stack downward without modifying RSP or volatile/arg regs.
sensibility_chkstk_darwin PROC
    cmp rax, 1000h
    jb chkstk_done
    push rcx
    push rax
    lea rcx, [rsp + 018h]              ; caller RSP prior to CALL (past rcx, rax, return addr)
chkstk_loop:
    sub rcx, 1000h
    sub rax, 1000h
    test dword ptr [rcx], eax
    cmp rax, 1000h
    jae chkstk_loop
    sub rcx, rax
    test dword ptr [rcx], eax
    pop rax
    pop rcx
chkstk_done:
    ret
sensibility_chkstk_darwin ENDP

; Nil-safe System V method/callback stub returning 0.
sensibility_sysv_noop_zero PROC
    xor eax, eax
    pxor xmm0, xmm0
    ret
sensibility_sysv_noop_zero ENDP

; System V ABI round-trip self-test callee:
; Sums 6 GPR args + 2 stack args, plus reads XMM0..XMM7 into packed checksum, clobbers RDI/RSI/XMM6-15 (all volatile in SysV!)
; and returns GPR sum in RAX, xor of stack7^stack8 in RDX, and packed float sum in XMM0.
sensibility_sysv_selftest_callee PROC
    mov eax, 0deadh                     ; test scratch
    mov rax, rdi
    add rax, rsi
    add rax, rdx
    add rax, rcx
    add rax, r8
    add rax, r9
    mov r10, qword ptr [rsp + 008h]     ; 7th arg (stack7)
    mov r11, qword ptr [rsp + 010h]     ; 8th arg (stack8)
    add rax, r10
    add rax, r11

    mov rdx, r10
    xor rdx, r11

    ; Sum float32 lanes across xmm0..xmm7 into xmm0
    addss xmm0, xmm1
    addss xmm0, xmm2
    addss xmm0, xmm3
    addss xmm0, xmm4
    addss xmm0, xmm5
    addss xmm0, xmm6
    addss xmm0, xmm7

    ; Deliberately clobber MS x64 non-volatiles that are caller-saved in System V AMD64
    mov rdi, 0123456789ABCDEFh
    mov rsi, 0FEDCBA9876543210h
    pcmpeqd xmm6, xmm6
    pcmpeqd xmm7, xmm7
    pcmpeqd xmm15, xmm15
    movaps xmm1, xmm0
    ret
sensibility_sysv_selftest_callee ENDP

END
