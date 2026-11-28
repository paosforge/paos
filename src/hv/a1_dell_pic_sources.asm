;; MODULE hv/a1_dell_pic_sources
;; LAYER 5
;; EXPORTS a1_dell_pic_sources_poll, a1_dell_pic_sources_abort, a1_dell_pic_sources_state, a1_dell_pic_sources_sample
;; IMPORTS hv/a1_dell_pic_delivery, hv/a1_i219_pic, hv/a1_i219_interrupt, hv/driver_domain_dell_owner, hv/vmx, hv/vm_profile, hv/guestnet, hv/guestpower, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Inert no-argument native source aggregation for the exact 0x8007 closure.
; poll0success/2terminal, no VM entry or window opening. Actual frozen delivery
; guard brackets read-only native source queries and all actual PIC requests.
; IRQ5 = console OR private power. IRQ6 = private I219 OR copied guestnet.
; The closed profile has no input/entropy/sound/WiFi/filesystem/HDA sources.
; Every timer raises at most one pending tick edge; IRQ0 receipt/time update
; belongs AFTER checked delivery, never to this request producer.
; sample: timestamp qword, mask dword, ordinal dword, raw sources dword,
; reserved zero dword. Raw bits: 0tick/4UART/5console/6guestnet/8power/9I219.

%macro A1DSRC_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DSRC_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_pic_sources_poll:
    A1DSRC_ENTER
    cmp dword [rel a1_dell_pic_sources_state],0
    je .begin
    cmp dword [rel a1_dell_pic_sources_state],1
    jne .bad
.begin:
    mov dword [rel a1_dell_pic_sources_state],4
    lea rdi,[rel a1dsrc_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    mov eax,[rel hv_linux_exits]
    test eax,eax
    jz .bad
    cmp eax,[rel a1_dell_pic_sources_sample+12]
    jbe .bad
    mov [rel a1dsrc_ordinal],eax
    call a1dsrc_guard
    test eax,eax
    jnz .bad
    call tsc_now
    test rax,rax
    jz .bad
    mov [rel a1dsrc_now],rax
    call a1dsrc_capture
    cmp eax,0xff
    ja .bad
    mov ebx,eax
    mov r14d,edx
    call a1dsrc_guard
    test eax,eax
    jnz .bad
    ; A tick is an edge. Deasserting the input preserves already-pending IRR
    ; and ISR; then the sampled due bit can latch at most one new IRR bit.
    lea rdi,[rel nd_dell_owner_binding]
    xor esi,esi
    xor edx,edx
    call a1_i219_pic_request
    test eax,eax
    jnz .bad
    xor r12d,r12d
.requests:
    call a1dsrc_guard
    test eax,eax
    jnz .bad
    lea rdi,[rel nd_dell_owner_binding]
    mov esi,r12d
    xor edx,edx
    bt ebx,r12d
    setc dl
    call a1_i219_pic_request
    test eax,eax
    jnz .bad
    inc r12d
    cmp r12d,8
    jb .requests
    ; A query or policy callback cannot swap another shared-line producer
    ; between observation and publication. No IRQ source is acknowledged here.
    call a1dsrc_capture
    cmp eax,ebx
    jne .bad
    cmp edx,r14d
    jne .bad
    call a1dsrc_guard
    test eax,eax
    jnz .bad
    mov rax,[rel a1dsrc_now]
    mov [rel a1_dell_pic_sources_sample],rax
    mov [rel a1_dell_pic_sources_sample+8],ebx
    mov [rel a1_dell_pic_sources_sample+16],r14d
    mov eax,[rel a1dsrc_ordinal]
    mov [rel a1_dell_pic_sources_sample+12],eax
    mov dword [rel a1_dell_pic_sources_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_pic_sources_abort
.out:
    A1DSRC_LEAVE

a1dsrc_capture:
    push rbx
    xor ebx,ebx
    cmp dword [rel vm_profile_live_devices],0x8007
    jne .bad
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .bad
    cmp rax,10000000
    ja .bad
    mov rdx,[rel a1dsrc_now]
    mov rcx,[rel hv_last_tick_tsc]
    test rcx,rcx
    jz .tick
    sub rdx,rcx
    jc .bad
    cmp rdx,rax
    jb .console
.tick:
    or ebx,1
.console:
    movzx eax,byte [rel hv_vcon_irq_pend]
    cmp eax,1
    ja .bad
    shl eax,5
    or ebx,eax
    call guestpower_irq_level
    cmp eax,1
    ja .bad
    shl eax,8
    or ebx,eax
    test byte [rel hv_linux_uart+3],0x80
    jnz .net
    test byte [rel hv_linux_uart+1],2
    jz .net
    test byte [rel hv_linux_uart+4],8
    jz .net
    cmp byte [rel hv_uart_thre],0
    jne .net
    or ebx,1<<4
.net:
    call guestnet_irq_level
    cmp eax,1
    ja .bad
    shl eax,6
    or ebx,eax
    lea rdi,[rel nd_dell_owner_binding]
    call a1_i219_interrupt_level
    cmp eax,1
    jne .bad
    cmp edx,1
    ja .bad
    shl edx,9
    or ebx,edx
    mov edx,ebx
    and ebx,0x71
    test edx,1<<8
    jz .nic
    or ebx,1<<5
.nic:
    test edx,1<<9
    jz .mask
    or ebx,1<<6
.mask:
    mov eax,ebx
    jmp .out
.bad:
    mov eax,-1
.out:
    pop rbx
    ret

a1dsrc_guard:
    sub rsp,8
    call a1_dell_pic_delivery_check_timer
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_pic_sources_state],4
    jne .bad
    cmp dword [rel hv_exit_reason],52
    jne .bad
    mov eax,[rel a1dsrc_ordinal]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    lea rdi,[rel a1dsrc_window]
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

a1_dell_pic_sources_abort:
    sub rsp,8
    mov dword [rel a1_dell_pic_sources_state],3
    call a1_dell_pic_delivery_abort
    mov eax,2
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_pic_sources 0
alignb 16
a1_dell_pic_sources_sample: resq 3
a1dsrc_window: resq 3
a1dsrc_now: resq 1
a1dsrc_ordinal: resd 1
a1_dell_pic_sources_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_pic_sources
