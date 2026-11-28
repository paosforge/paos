;; MODULE hv/a1_dell_interrupt
;; LAYER 5
;; EXPORTS a1_dell_interrupt_init, a1_dell_interrupt_poll, a1_dell_interrupt_abort, a1_dell_interrupt_state, a1_dell_interrupt_sample
;; IMPORTS hv/a1_i219_interrupt, hv/a1_dell_io_guard, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/vmx, bus/hal, core/time
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; No argument supplies authority. init0/2 parked; poll1/2 requires the original
; ALREADY OPEN timer52. Exactly one physical read-clear ICR per sequence;
; ambiguous reads are terminal, never repeated. No physical mask write,
; IRQ injection, CPU completion, guest resume, window opening or retirement.
; Private sample {sequence64, rawICR32, valid32}; valid published LAST after
; all native checks and actual private-model observation. Not a guest receipt.

%macro A1DI_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DI_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_interrupt_init:
    A1DI_ENTER
    cmp dword [rel a1_dell_interrupt_state],0
    jne .bad
    mov dword [rel a1_dell_interrupt_state],4
    xor r13d,r13d
    lea rdi,[rel a1di_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1di_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1di_region],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1di_region+8],rax
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .bad
    cmp rax,10000000
    ja .bad
    mov [rel a1di_khz],rax
    call tsc_now
    mov [rel a1di_clock],rax
    call a1di_guard
    test eax,eax
    jnz .bad
    lea rdi,[rel a1di_binding]
    mov esi,256
    call a1_i219_interrupt_init
    test eax,eax
    jnz .bad
    call a1di_guard
    test eax,eax
    jnz .bad
    cmp dword [rel a1_i219_interrupt_state],1
    jne .bad
    mov dword [rel a1_dell_interrupt_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_interrupt_abort
.out:
    A1DI_LEAVE

a1_dell_interrupt_poll:
    A1DI_ENTER
    cmp dword [rel a1_dell_interrupt_state],1
    jne .bad
    mov dword [rel a1_dell_interrupt_state],4
    mov dword [rel a1_dell_interrupt_sample+12],0
    mov dword [rel a1_dell_interrupt_sample+8],0
    mov r13d,1
    lea rdi,[rel a1di_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    mov eax,[rel hv_linux_exits]
    cmp eax,[rel a1di_last_ordinal]
    jbe .bad
    mov [rel a1di_ordinal],eax
    cmp dword [rel hv_exit_reason],52
    jne .bad
    cmp qword [rel a1_dell_interrupt_sample],-1
    je .bad
    call a1di_guard
    test eax,eax
    jnz .bad
    mov eax,[rel a1di_ordinal]
    mov [rel a1di_last_ordinal],eax
    inc qword [rel a1_dell_interrupt_sample] ; consume before possible ICR effect
    lea rdi,[rel a1di_region]
    mov esi,0xc0
    call hal_mmio_read32
    mov r14d,eax
    setc r15b
    call a1di_guard
    test eax,eax
    jnz .bad
    test r15b,r15b
    jnz .bad
    cmp r14d,-1
    je .bad
    lea rdi,[rel a1di_binding]
    mov rsi,[rel a1_dell_interrupt_sample]
    mov edx,r14d
    call a1_i219_interrupt_observe
    test eax,eax
    jnz .bad
    call a1di_guard
    test eax,eax
    jnz .bad
    cmp dword [rel a1_i219_interrupt_state],1
    jne .bad
    mov [rel a1_dell_interrupt_sample+8],r14d
    mov dword [rel a1_dell_interrupt_sample+12],1
    mov dword [rel a1_dell_interrupt_state],1
    mov eax,1
    jmp .out
.bad:
    call a1_dell_interrupt_abort
.out:
    A1DI_LEAVE

a1di_guard:
    sub rsp,8
    call a1di_same
    test eax,eax
    jnz .bad
    test r13d,r13d
    jz .parked
    call a1_dell_io_guard_timer
    jmp .checked
.parked:
    call a1_dell_io_guard_parked
.checked:
    test eax,eax
    jnz .bad
    call tsc_now
    cmp rax,[rel a1di_clock]
    jb .bad
    mov [rel a1di_clock],rax
    call a1di_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1di_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel a1_dell_interrupt_state],4
    jne .bad
    mov rax,[rel a1di_region]
    cmp rax,[rel a1_dell_bar_base]
    jne .bad
    mov rax,[rel a1di_region+8]
    cmp rax,[rel a1_dell_bar_bytes]
    jne .bad
    mov rax,[rel a1di_khz]
    cmp rax,[rel tsc_khz]
    jne .bad
    test r13d,r13d
    jz .binding
    cmp dword [rel hv_exit_reason],52
    jne .bad
    mov eax,[rel a1di_ordinal]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    lea rdi,[rel a1di_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
.binding:
    lea rdi,[rel a1di_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1di_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1di_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_dell_interrupt_abort:
    sub rsp,8
    mov dword [rel a1_dell_interrupt_state],3
    mov qword [rel a1_dell_interrupt_sample+8],0
    call a1_i219_interrupt_abort
    mov eax,2
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_interrupt 0
alignb 16
a1di_binding: resb 2312
a1di_config: resb 608
a1di_region: resq 2
a1di_window: resq 3
a1di_clock: resq 1
a1di_khz: resq 1
a1di_ordinal: resd 1
a1di_last_ordinal: resd 1
a1_dell_interrupt_state: resd 1
alignb 8
a1_dell_interrupt_sample: resq 2
%endmacro
WDATA_BSS_DEFER WDATA_dell_interrupt
