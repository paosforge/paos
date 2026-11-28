;; MODULE hv/a1_dell_pic_delivery
;; LAYER 5
;; EXPORTS a1_dell_pic_delivery_init, a1_dell_pic_delivery_check_timer, a1_dell_pic_deliver, a1_dell_pic_delivery_abort, a1_dell_pic_delivery_state
;; IMPORTS hv/a1_i219_pic, hv/a1_dell_io_guard, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/vmx, hv/guest_lapic, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Inert native checked PIC VM-entry writer, no production dispatch/caller.
; init()0/2 parked freezes native owner/config/BAR/clock, existing PIC required.
; deliver(EDI master line0..7) ->0 blocked/1 queued/2 sticky terminal.
; A line argument grants no authority: actual policy pending/priority/ISR,
; reason52/open native window, original custody, actual entry/IF/shadow and
; native LAPIC gate must all agree. No window opens/renews here.
; The trusted native producer still owes actual all-source pending and IRQ6
; OR composition. This writer neither fabricates those nor closes full H4.

%macro A1DPIC_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DPIC_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_pic_delivery_init:
    A1DPIC_ENTER
    cmp dword [rel a1_dell_pic_delivery_state],0
    jne .bad
    mov dword [rel a1_dell_pic_delivery_state],4
    xor r13d,r13d
    lea rdi,[rel a1dpic_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1dpic_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1dpic_bar],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1dpic_bar+8],rax
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .bad
    cmp rax,10000000
    ja .bad
    mov [rel a1dpic_khz],rax
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call tsc_now
    test rax,rax
    jz .bad
    mov [rel a1dpic_clock],rax
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1dpic_same
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_pic_delivery_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_pic_delivery_abort
.out:
    A1DPIC_LEAVE

; No authority or window opening: compare the original init sources against
; an already-open native timer window. Aggregation freezes that window itself.
; A consumed ordinal stays consumed; this entry cannot permit another write.
a1_dell_pic_delivery_check_timer:
    A1DPIC_ENTER
    cmp dword [rel a1_dell_pic_delivery_state],1
    jne .bad
    mov dword [rel a1_dell_pic_delivery_state],4
    mov r13d,1
    mov eax,[rel hv_linux_exits]
    mov [rel a1dpic_ordinal],eax
    lea rdi,[rel a1dpic_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    call a1dpic_guard
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_pic_delivery_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_pic_delivery_abort
.out:
    A1DPIC_LEAVE

a1_dell_pic_deliver:
    A1DPIC_ENTER
    mov r12d,edi
    mov r13d,1
    cmp dword [rel a1_dell_pic_delivery_state],1
    jne .bad
    cmp r12d,7
    ja .bad
    mov dword [rel a1_dell_pic_delivery_state],4
    mov eax,[rel hv_linux_exits]
    test eax,eax
    jz .bad
    cmp eax,[rel a1dpic_consumed_ordinal]
    jbe .bad
    mov [rel a1dpic_ordinal],eax
    lea rdi,[rel a1dpic_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    call a1dpic_guard
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dpic_binding]
    mov esi,r12d
    call a1_i219_pic_can
    test eax,eax
    jz .blocked
    cmp eax,1
    jne .bad
    mov r15d,edx
    call a1dpic_capture
    test eax,eax
    jnz .bad
    call glapic_pic_blocked
    mov ebx,eax
    call a1dpic_guard
    test eax,eax
    jnz .bad
    call a1dpic_vmcs_same
    test eax,eax
    jnz .bad
    test ebx,ebx
    jnz .blocked
    mov rax,[rel a1dpic_cpu]
    test eax,0x80000000
    jnz .blocked
    ; A partially delivered event owns the next entry. The resume path
    ; reinjects vectoring before any new PIC event; never overwrite it.
    test dword [rel a1dpic_cpu+32],0x80000000
    jnz .blocked
    test qword [rel a1dpic_cpu+8],1<<9
    jz .blocked
    test qword [rel a1dpic_cpu+16],7
    jnz .blocked
    ; The policy checks eligibility/vector again and consumes IRR/sets ISR
    ; before a possible CPU effect. Any subsequent refusal is sticky terminal.
    lea rdi,[rel a1dpic_binding]
    mov esi,r12d
    mov edx,r15d
    call a1_i219_pic_commit
    test eax,eax
    jnz .bad
    call a1dpic_guard
    test eax,eax
    jnz .bad
    call a1dpic_vmcs_same
    test eax,eax
    jnz .bad
    mov eax,[rel a1dpic_ordinal]
    mov [rel a1dpic_consumed_ordinal],eax
    mov dword [rel a1_dell_pic_delivery_state],2
    mov eax,r15d
    or eax,0x80000000              ; external interrupt, no error code
    mov [rel a1dpic_entry],rax
    mov edi,0x4016
    vmwrite rdi,rax
    jc .bad
    jz .bad
    call a1dpic_read
    jc .bad
    cmp rax,[rel a1dpic_entry]
    jne .bad
    ; A queued vector alone is not success. Charge the final native guard
    ; and rejoin every original source plus the changed entry field.
    call a1dpic_guard
    test eax,eax
    jnz .bad
    mov rax,[rel a1dpic_entry]
    mov [rel a1dpic_cpu],rax
    call a1dpic_vmcs_same
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_pic_delivery_state],1
    mov eax,1
    jmp .out
.blocked:
    ; No policy consumption, VM write, counter or success receipt.
    mov dword [rel a1_dell_pic_delivery_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_pic_delivery_abort
.out:
    A1DPIC_LEAVE

a1dpic_guard:
    sub rsp,8
    call a1_dell_io_guard_timer
    test eax,eax
    jnz .bad
    call tsc_now
    cmp rax,[rel a1dpic_clock]
    jb .bad
    cmp rax,[rel a1dpic_window]
    jb .bad
    mov rdx,[rel a1dpic_window+8]
    sub rdx,rax
    jc .bad
    cmp rdx,[rel a1dpic_window+16]
    jbe .bad
    mov [rel a1dpic_clock],rax
    call a1dpic_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dpic_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    mov eax,[rel a1_dell_pic_delivery_state]
    cmp eax,4
    je .state
    cmp eax,2
    jne .bad
.state:
    cmp dword [rel a1_i219_pic_state],1
    jne .bad
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    mov rax,[rel tsc_khz]
    cmp rax,[rel a1dpic_khz]
    jne .bad
    mov rax,[rel a1_dell_bar_base]
    cmp rax,[rel a1dpic_bar]
    jne .bad
    mov rax,[rel a1_dell_bar_bytes]
    cmp rax,[rel a1dpic_bar+8]
    jne .bad
    lea rdi,[rel a1dpic_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dpic_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dpic_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    test r13d,r13d
    jz .ok
    cmp dword [rel hv_exit_reason],52
    jne .bad
    mov eax,[rel hv_linux_exits]
    cmp eax,[rel a1dpic_ordinal]
    jne .bad
    lea rdi,[rel a1dpic_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    repe cmpsq
    jne .bad
.ok:
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

; Actual pending entry, RFLAGS, interruptibility, reason and IDT vectoring.
a1dpic_capture:
    push rbx
    xor ebx,ebx
.loop:
    lea rdx,[rel a1dpic_fields]
    movzx edi,word [rdx+rbx*2]
    call a1dpic_read
    jc .bad
    lea rdx,[rel a1dpic_cpu]
    mov [rdx+rbx*8],rax
    inc ebx
    cmp ebx,5
    jb .loop
    cmp qword [rel a1dpic_cpu+24],52
    jne .bad
    test qword [rel a1dpic_cpu+8],2
    jz .bad
    mov rax,[rel a1dpic_cpu]
    shr rax,32
    jnz .bad
    mov rax,[rel a1dpic_cpu+16]
    test rax,~0x1f
    jnz .bad
    mov rax,[rel a1dpic_cpu+32]
    shr rax,32
    jnz .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    pop rbx
    ret

a1dpic_vmcs_same:
    push rbx
    xor ebx,ebx
.loop:
    lea rdx,[rel a1dpic_fields]
    movzx edi,word [rdx+rbx*2]
    call a1dpic_read
    jc .bad
    lea rdx,[rel a1dpic_cpu]
    cmp rax,[rdx+rbx*8]
    jne .bad
    inc ebx
    cmp ebx,5
    jb .loop
    call a1dpic_guard              ; charge every actual read to the same budget
    jmp .out
.bad:
    mov eax,2
.out:
    pop rbx
    ret

a1dpic_read:
    vmread rax,rdi
    jna .bad
    clc
    ret
.bad:
    stc
    ret

a1_dell_pic_delivery_abort:
    sub rsp,8
    mov dword [rel a1_dell_pic_delivery_state],3
    call a1_i219_pic_abort
    mov eax,2
    add rsp,8
    ret

a1dpic_fields: dw 0x4016,0x6820,0x4824,0x4402,0x4408

%include "core/abi/wdata.inc"
%macro WDATA_dell_pic_delivery 0
alignb 16
a1dpic_binding: resb 2312
a1dpic_config: resb 608
a1dpic_bar: resq 2
a1dpic_window: resq 3
a1dpic_cpu: resq 5
a1dpic_entry: resq 1
a1dpic_clock: resq 1
a1dpic_khz: resq 1
a1dpic_ordinal: resd 1
a1dpic_consumed_ordinal: resd 1
a1_dell_pic_delivery_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_pic_delivery
