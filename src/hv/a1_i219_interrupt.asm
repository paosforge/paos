;; MODULE hv/a1_i219_interrupt
;; LAYER 5
;; EXPORTS a1_i219_interrupt_init, a1_i219_interrupt_observe, a1_i219_interrupt_access, a1_i219_interrupt_level, a1_i219_interrupt_abort, a1_i219_interrupt_state
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Private virtual cause/mask POLICY, no physical accessor or IRQ injection.
; init(RDI original A1VI256, RSI256) -> EAX0/2; one original owner only.
; observe(RDI same plan, RSI strictly newer native sequence, RDX raw ICR)
; -> EAX0/2. Actual native capture/held IRQ/config/clock/owner guards are owed
; by the future caller; this leaf is not a physical observation receipt.
; access(RDI plan, ESI offset, EDX1read/2write, ECX value) -> EAX1/2,
; EDX read value (zero on write), ECX pending virtual level. No physical write.
; level(RDI plan) -> EAX1/2, EDX pending level; neither consumes nor injects.
; abort() ->2 sticky terminal, masks and clears all virtual causes.
; Facts: Intel BSD e1000_regs/defines in FreeBSD commit0857b57787cb2bdd2bb123b12638ea5e4c10eabd;
; kept dev/net/e1000e.asm. Exact provenance/limits in a1_i219_interrupt.md.

A1IV_CAUSES equ 0xdf              ; TXDW/TXQE/LSC/RXSEQ/RXDMT0/RXO/RXT0

%macro A1IV_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
%endmacro
%macro A1IV_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_i219_interrupt_init:
    A1IV_ENTER
    cmp dword [rel a1_i219_interrupt_state],0
    jne .bad
    cmp r13,256
    jne .bad
    call a1iv_pointer
    test eax,eax
    jnz .bad
    cmp dword [r12],0x49563141
    jne .bad
    cmp dword [r12+4],0x01000001
    jne .bad
    cmp dword [r12+40],0xfe
    jne .bad
    cmp dword [r12+44],1
    jne .bad
    mov ecx,8
.ids:
    cmp qword [r12+rcx],0
    je .bad
    add ecx,8
    cmp ecx,40
    jb .ids
    mov rax,[r12+88]
    or rax,[r12+96]
    or rax,[r12+104]
    or rax,[r12+112]
    jz .bad
    mov ecx,120
.zero:
    cmp qword [r12+rcx],0
    jne .bad
    add ecx,8
    cmp ecx,256
    jb .zero
    lea rdi,[rel a1iv_plan]
    mov rsi,r12
    mov ecx,32
    cld
    rep movsq
    mov qword [rel a1iv_sequence],0
    mov dword [rel a1iv_mask],0
    mov dword [rel a1iv_causes],0
    mov dword [rel a1_i219_interrupt_state],1
    xor eax,eax
    xor edx,edx
    xor ecx,ecx
    jmp .out
.bad:
    call a1_i219_interrupt_abort
.out:
    A1IV_LEAVE

a1_i219_interrupt_observe:
    A1IV_ENTER
    call a1iv_owner
    test eax,eax
    jnz .bad
    cmp r13,[rel a1iv_sequence]
    jbe .bad
    mov eax,0x80000000|A1IV_CAUSES
    not rax
    test r14,rax                  ; no hidden management/reset/fatal cause
    jnz .bad
    mov [rel a1iv_sequence],r13
    mov eax,r14d
    and eax,A1IV_CAUSES           ; physical assertion is not virtual authority
    or [rel a1iv_causes],eax
    call a1iv_pending
    xor edx,edx
    xor eax,eax
    jmp .out
.bad:
    call a1_i219_interrupt_abort
.out:
    A1IV_LEAVE

a1_i219_interrupt_access:
    A1IV_ENTER
    call a1iv_owner
    test eax,eax
    jnz .bad
    xor edx,edx
    cmp r14d,1
    je .read
    cmp r14d,2
    jne .bad
    mov eax,r15d
    and eax,A1IV_CAUSES           ; unsupported virtual mask/cause bits ignored
    cmp r13d,0xd0
    je .set_mask
    cmp r13d,0xd8
    je .clear_mask
    cmp r13d,0xc8
    jne .bad                     ; ICR is read/clear, never physical W1C
    or [rel a1iv_causes],eax      ; explicit guest software cause only
    jmp .handled
.set_mask:
    or [rel a1iv_mask],eax
    jmp .handled
.clear_mask:
    not eax
    and [rel a1iv_mask],eax
    jmp .handled
.read:
    cmp r13d,0xc0
    je .cause
    cmp r13d,0xd0
    je .mask
    cmp r13d,0xd8
    je .handled                  ; write-only virtual register reads zero
    cmp r13d,0xc8
    jne .bad
    jmp .handled
.mask:
    mov edx,[rel a1iv_mask]
    jmp .handled
.cause:
    mov edx,[rel a1iv_causes]
    test edx,[rel a1iv_mask]
    jz .consume
    or edx,0x80000000
.consume:
    mov dword [rel a1iv_causes],0
.handled:
    call a1iv_pending
    mov eax,1
    jmp .out
.bad:
    call a1_i219_interrupt_abort
.out:
    A1IV_LEAVE

a1_i219_interrupt_level:
    A1IV_ENTER
    call a1iv_owner
    test eax,eax
    jnz .bad
    call a1iv_pending
    mov edx,ecx
    mov eax,1
    jmp .out
.bad:
    call a1_i219_interrupt_abort
.out:
    A1IV_LEAVE

a1iv_pending:
    xor ecx,ecx
    mov eax,[rel a1iv_causes]
    test eax,[rel a1iv_mask]
    setnz cl
    ret

a1iv_pointer:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    test r12,r12
    jz .bad
    test r12,7
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1iv_owner:
    cmp dword [rel a1_i219_interrupt_state],1
    jne .bad
    call a1iv_pointer
    test eax,eax
    jnz .bad
    mov rdi,r12
    lea rsi,[rel a1iv_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_i219_interrupt_abort:
    mov dword [rel a1_i219_interrupt_state],3
    mov dword [rel a1iv_mask],0
    mov dword [rel a1iv_causes],0
    xor edx,edx
    xor ecx,ecx
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_i219_interrupt 0
alignb 8
a1_i219_interrupt_state: resd 1
a1iv_mask: resd 1
a1iv_causes: resd 1
alignb 8
a1iv_sequence: resq 1
a1iv_plan: resb 256
%endmacro
WDATA_BSS_DEFER WDATA_i219_interrupt
