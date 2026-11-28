;; MODULE hv/a1_dell_virtual_full
;; LAYER 5
;; EXPORTS a1_dell_full_check_resume, a1_dell_full_init, a1_dell_full_exit, a1_dell_full_timer, a1_dell_full_abort, a1_dell_full_check_pio, a1_dell_full_state
;; IMPORTS hv/a1_dell_capture, hv/a1_dell_completion, hv/a1_dell_facts, hv/a1_dell_io_guard, hv/a1_dell_interrupt, hv/a1_dell_pic_delivery, hv/a1_dell_pic_sources, hv/a1_dell_data_exit, hv/a1_dell_virtual_exit, hv/a1_i219_virtual, hv/a1_i219_identity, hv/a1_i219_interrupt, hv/a1_i219_pic, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/vmx, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Inert full virtual allowlist composition, no argument supplies authority.
; init0/2 follows actual virtual/data initialization and initializes native ICR.
; exit1/2 consumes actual capture/decoder/model/CPU once. timer1/2 opens ONE
; timer window, refreshes facts, observes actual ICR, aggregates sources and
; queues at most one checked PIC vector, then checks and closes the window.
; PIC policy is initialized here; byte PIO/EOI uses the guarded scalar controller.
; No physical mask write, production dispatch, VM entry, launch or release.

%macro A1DFUL_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DFUL_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_full_init:
    A1DFUL_ENTER
    cmp dword [rel a1_dell_full_state],0
    jne .bad
    mov dword [rel a1_dell_full_state],4
    xor r13d,r13d
    lea rdi,[rel a1dful_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1dful_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1dful_bar],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1dful_bar+8],rax
    mov rax,[rel tsc_khz]
    mov [rel a1dful_khz],rax
    call a1dful_same
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1_dell_interrupt_init
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dful_binding]
    mov esi,256
    call a1_i219_pic_init
    test eax,eax
    jnz .bad
    call a1_dell_pic_delivery_init
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_pic_sources_state],0
    jne .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1dful_same
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_interrupt_state],1
    jne .bad
    cmp dword [rel a1_i219_interrupt_state],1
    jne .bad
    cmp dword [rel a1_i219_pic_state],1
    jne .bad
    cmp dword [rel a1_dell_pic_delivery_state],1
    jne .bad
    mov dword [rel a1_dell_full_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_full_abort
.out:
    A1DFUL_LEAVE

a1_dell_full_exit:
    A1DFUL_ENTER
    mov r13d,1
    call a1dful_begin
    test eax,eax
    jnz .bad
    call a1_dell_capture
    cmp eax,1
    jne .bad
    call a1_dell_completion_decode_virtual_full
    cmp eax,1
    jne .bad
    lea rdi,[rel a1dful_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    rep movsq
    call a1dful_exit_check
    test eax,eax
    jnz .bad
    mov esi,[rel a1dful_record+264]
    cmp esi,0x18
    je .identity
    cmp esi,0x5400
    je .identity
    cmp esi,0x5404
    je .identity
    cmp esi,0xc0
    je .irq
    cmp esi,0xc8
    je .irq
    cmp esi,0xd0
    je .irq
    cmp esi,0xd8
    je .irq
    ; Every other decoder-admitted operation belongs to the original model.
    ; It still refuses unknown offsets; there is no physical fallback.
    call a1_dell_facts_access
    cmp eax,1
    ja .bad
    call a1dful_exit_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dful_binding]
    lea rsi,[rel a1_dell_facts_access_record]
    mov edx,[rel a1dful_record+264]
    mov ecx,[rel a1dful_record+268]
    mov r8d,[rel a1dful_record+280]
    call a1_i219_virtual_access
    jmp .modeled
.identity:
    lea rdi,[rel a1dful_binding]
    mov edx,[rel a1dful_record+268]
    mov ecx,[rel a1dful_record+280]
    call a1_i219_identity_access
    jmp .modeled
.irq:
    lea rdi,[rel a1dful_binding]
    mov edx,[rel a1dful_record+268]
    mov ecx,[rel a1dful_record+280]
    call a1_i219_interrupt_access
.modeled:
    cmp eax,1
    jne .bad
    mov ebx,edx
    call a1dful_exit_check
    test eax,eax
    jnz .bad
    mov edi,ebx
    call a1_dell_completion_apply
    cmp eax,1
    jne .bad
    mov dword [rel a1_dell_full_state],1
    mov eax,1
    jmp .out
.bad:
    call a1_dell_full_abort
.out:
    A1DFUL_LEAVE

a1_dell_full_timer:
    A1DFUL_ENTER
    xor r14d,r14d                  ; publish a tick receipt only after closure
    mov r13d,2
    call a1dful_begin
    test eax,eax
    jnz .bad
    call nd_dell_owner_open_timer
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dful_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    mov eax,[rel hv_linux_exits]
    mov [rel a1dful_ordinal],eax
    call a1dful_timer_check
    test eax,eax
    jnz .bad
    call a1_dell_facts_poll
    cmp eax,1
    jbe .facts
    cmp eax,3                       ; native not-due, not fabricated freshness
    jne .bad
.facts:
    call a1dful_timer_check
    test eax,eax
    jnz .bad
    call a1_dell_interrupt_poll
    cmp eax,1
    jne .bad
    call a1dful_timer_check
    test eax,eax
    jnz .bad
    call a1_dell_pic_sources_poll
    test eax,eax
    jnz .bad
    xor r12d,r12d
.pic:
    call a1dful_timer_check
    test eax,eax
    jnz .bad
    mov edi,r12d
    call a1_dell_pic_deliver
    cmp eax,1
    je .queued
    test eax,eax
    jnz .bad                         ; terminal2 must never mean injected
    inc r12d
    cmp r12d,8
    jb .pic
    jmp .checked
.queued:
    test r12d,r12d
    jnz .checked
    mov r14d,1                     ; checked IRQ0 write, not yet a receipt
.checked:
    call a1dful_timer_check
    test eax,eax
    jnz .bad
    call nd_dell_owner_close_exit
    test eax,eax
    jnz .bad
    test r14d,r14d
    jz .closed
    ; Only a checked IRQ0 write AND successful final window closure count.
    ; A late refusal still stops entry, even if ENTRY_INTR was published.
    mov rax,[rel a1_dell_pic_sources_sample]
    mov [rel hv_last_tick_tsc],rax
    inc dword [rel hv_tick_inj_ct]
    inc qword [rel hv_guestcpu_interrupts]
.closed:
    mov dword [rel a1_dell_full_state],1
    mov eax,1
    jmp .out
.bad:
    call a1_dell_full_abort
.out:
    A1DFUL_LEAVE

; Read-only closure check for production resume. No I/O/window/PIC authority.
a1_dell_full_check_resume:
    A1DFUL_ENTER
    mov r13d,1
    call a1dful_begin
    test eax,eax
    jnz .bad
    call nd_dell_owner_check_resume
    test eax,eax
    jnz .bad
    call a1dful_same
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_full_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_full_abort
.out:
    A1DFUL_LEAVE

; Native scalar PIO checks the same original full init sources, not an
; operation-local replacement plan. This entry never opens or renews a window.
a1_dell_full_check_pio:
    A1DFUL_ENTER
    mov r13d,1
    call a1dful_begin
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_pio
    test eax,eax
    jnz .bad
    call a1dful_same
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_full_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_full_abort
.out:
    A1DFUL_LEAVE

a1dful_begin:
    sub rsp,8
    cmp dword [rel a1_dell_full_state],1
    jne .bad
    mov dword [rel a1_dell_full_state],4
    call a1dful_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dful_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel a1_dell_full_state],4
    jne .bad
    cmp dword [rel a1_dell_data_exit_state],1
    jne .bad
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    mov eax,[rel a1_i219_virtual_state]
    dec eax
    cmp eax,1
    ja .bad
    mov eax,[rel a1_i219_identity_state]
    dec eax
    cmp eax,1
    ja .bad
    test r13d,r13d
    jz .binding
    cmp dword [rel a1_i219_pic_state],1
    jne .bad
    cmp dword [rel a1_dell_pic_delivery_state],1
    jne .bad
    cmp dword [rel a1_dell_pic_sources_state],1
    ja .bad
    cmp dword [rel a1_dell_interrupt_state],1
    jne .bad
    cmp dword [rel a1_i219_interrupt_state],1
    jne .bad
.binding:
    lea rdi,[rel a1dful_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dful_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dful_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    mov rax,[rel a1dful_bar]
    cmp rax,[rel a1_dell_bar_base]
    jne .bad
    mov rax,[rel a1dful_bar+8]
    cmp rax,[rel a1_dell_bar_bytes]
    jne .bad
    mov rax,[rel a1dful_khz]
    cmp rax,[rel tsc_khz]
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1dful_exit_check:
    sub rsp,8
    call a1_dell_io_guard_exit
    test eax,eax
    jnz .bad
    call a1_dell_capture_check
    test eax,eax
    jnz .bad
    call a1dful_same
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dful_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dful_timer_check:
    sub rsp,8
    call a1_dell_io_guard_timer
    test eax,eax
    jnz .bad
    call a1dful_same
    test eax,eax
    jnz .bad
    cmp dword [rel hv_exit_reason],52
    jne .bad
    mov eax,[rel a1dful_ordinal]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    lea rdi,[rel a1dful_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1_dell_full_abort:
    sub rsp,8
    mov dword [rel a1_dell_full_state],3
    call a1_dell_interrupt_abort
    call a1_dell_pic_sources_abort    ; terminalizes delivery and actual PIC
    call a1_dell_data_abort           ; also identity/virtual/capture terminal
    mov eax,2
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_virtual_full 0
alignb 16
a1dful_binding: resb 2312
a1dful_config: resb 608
a1dful_record: resb 384
a1dful_window: resq 3
a1dful_bar: resq 2
a1dful_khz: resq 1
a1dful_ordinal: resd 1
a1_dell_full_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_virtual_full
