;; MODULE hv/a1_dell_facts
;; LAYER 5
;; EXPORTS a1_dell_facts_init, a1_dell_facts_poll, a1_dell_facts_access, a1_dell_facts_record, a1_dell_facts_access_record, a1_dell_facts_state
;; IMPORTS hv/a1_dell_mii, hv/a1_dell_io_guard, hv/driver_domain_dell_prepare, hv/driver_domain_dell_owner, hv/a1_dell_bar, hv/vmx, bus/hal, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired complete MII snapshot and composite formatter, NO dispatcher.
; init noarg parked, once, produces actual initial A1VF. poll noarg actual
; already-open timer52. access noarg actual already-open EPT48, MAC read only.
; EAX0 complete valid;1 clean invalid (initialized only);2 terminal held;
; 3 not due, exact previous record retained. No permission/launch authority.
; Private A1MF368: magic/version, MDIOseq8, start16/end24, valid32,
; PHY36/bitmap40/reserved44, MII32words48, full original plan112.
; It is NOT an A1VF. The separate formatter enforces age32ms and combines
; current raw MAC; it never infers freshness from poll success.

%macro A1DF_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,72
    lea r12,[rel a1_dell_facts_record]
%endmacro
%macro A1DF_LEAVE 0
    add rsp,72
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_facts_init:
    xor eax,eax
    jmp a1df_enter
a1_dell_facts_poll:
    mov eax,1
    jmp a1df_enter
a1_dell_facts_access:
    mov eax,2
a1df_enter:
    A1DF_ENTER
    mov r13d,eax
    cmp r13d,2
    jne .flags
    call a1df_clear_access
.flags:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    test r13d,r13d
    jnz .poll
    cmp qword [rel a1_dell_facts_state],0
    jne .bad
    lea rdi,[rel a1df_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[r12+112]
    lea rsi,[rel a1df_binding]
    mov ecx,256/8
    rep movsq
    lea rdi,[rel a1df_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1df_region],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1df_region+8],rax
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .bad
    cmp rax,10000000
    ja .bad
    mov [rel a1df_khz],rax
    mov dword [r12],0x464d3141
    mov dword [r12+4],0x01700001
    mov dword [r12+36],2
    mov dword [r12+40],0x867f
    jmp .enter
.poll:
    cmp qword [rel a1_dell_facts_state],2
    jne .bad
.enter:
    mov qword [rel a1_dell_facts_state],4
    mov rdi,rsp
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    mov eax,[rel hv_linux_exits]
    mov [rsp+24],eax
    mov eax,[rel hv_exit_reason]
    mov [rsp+28],eax
    ; Saved window lives at rsp+0, but helper calls change RSP: R14 retains
    ; its original address throughout all guards/transactions.
    mov r14,rsp
    call a1df_guard
    test eax,eax
    jnz .bad
    cmp r13d,2
    je .access
    test r13d,r13d
    jz .capture
    mov rax,[rel a1df_clock]
    sub rax,[rel a1df_last_attempt]
    jc .bad
    mov rdx,[rel a1df_khz]
    shl rdx,3
    cmp rax,rdx
    jb .not_due
.capture:
    mov dword [r12+32],0
    call a1df_clear_words
    cmp qword [r12+8],-1
    je .bad
    inc qword [r12+8]
    mov rax,[rel a1df_clock]
    mov [r12+16],rax
    mov [rel a1df_last_attempt],rax
    xor ebx,ebx
.words:
    lea r15,[rel a1df_registers]
    movzx edi,byte [r15+rbx]
    test r13d,r13d
    jz .parked_word
    call a1_dell_mii_read_timer
    jmp .word
.parked_word:
    call a1_dell_mii_read_parked
.word:
    cmp eax,1
    je .unavailable
    test eax,eax
    jnz .bad
    movzx ecx,byte [r15+rbx]
    mov [r12+48+rcx*2],dx
    call a1df_guard
    test eax,eax
    jnz .bad
    inc ebx
    cmp ebx,10
    jb .words
    call a1df_guard
    test eax,eax
    jnz .bad
    mov rax,[rel a1df_clock]
    mov [r12+24],rax
    sub rax,[r12+16]
    jc .bad
    mov rdx,[rel a1df_khz]
    shl rdx,5                    ; capture span <=32ms, never a guessed cadence
    cmp rax,rdx
    ja .unavailable
    test word [r12+48],0xcc00     ; reset/loopback/powerdown/isolate not success
    jnz .unavailable
    cmp word [r12+52],0
    je .unavailable
    cmp word [r12+52],0xffff
    je .unavailable
    cmp word [r12+54],0
    je .unavailable
    cmp word [r12+54],0xffff
    je .unavailable
    mov eax,[r12+52]
    test r13d,r13d
    jz .initial_ids
    cmp eax,[rel a1df_ids]
    jne .unavailable
    jmp .publish
.initial_ids:
    mov [rel a1df_ids],eax        ; only actual complete initial words, no fallback
.publish:
    mov dword [r12+32],1          ; complete private publication LAST, IF0 only
    test r13d,r13d
    jz .access                   ; actual parked launch A1VF, before any guest
    mov qword [rel a1_dell_facts_state],2
    xor eax,eax
    jmp .out
.not_due:
    mov qword [rel a1_dell_facts_state],2
    mov eax,3
    jmp .out
.access:
    ; This is an independently sequenced composite observation, NOT a new
    ; MII capture. No MDIO/SWFLAG write, poll or schedule update can occur.
    call a1df_clear_access
    cmp qword [rel a1df_access_seq],-1
    je .bad
    inc qword [rel a1df_access_seq]
    lea r15,[rel a1_dell_facts_access_record]
    mov dword [r15],0x46563141
    mov dword [r15+4],0x00800001
    lea rdi,[r15+8]
    lea rsi,[r12+112+8]
    mov ecx,4
    cld
    rep movsq
    mov rax,[rel a1df_access_seq]
    mov [r15+40],rax
    call a1df_guard
    test eax,eax
    jnz .bad
    lea rdi,[rel a1df_region]
    mov esi,8
    call hal_mmio_read32
    mov [r14+32],eax
    setc byte [r14+36]
    call a1df_guard
    test eax,eax
    jnz .bad
    cmp byte [r14+36],0
    jne .invalid_access
    cmp dword [r14+32],-1
    je .invalid_access
    cmp dword [r12+32],1
    jne .invalid_access
    mov rax,[r12+24]
    cmp rax,[r12+16]
    jb .invalid_access
    cmp [rel a1df_clock],rax
    jb .invalid_access
    mov rax,[rel a1df_clock]
    sub rax,[r12+16]
    jc .invalid_access
    mov rdx,[rel a1df_khz]
    shl rdx,5
    cmp rax,rdx
    ja .invalid_access
    mov eax,[r14+32]
    mov [r15+48],eax
    mov dword [r15+52],2
    mov dword [r15+56],0x867f
    lea rdi,[r15+64]
    lea rsi,[r12+48]
    mov ecx,8
    cld
    rep movsq
    mov qword [rel a1_dell_facts_state],2
    mov dword [r15+60],1          ; valid last, separately fresh ACCESS sequence
    xor eax,eax
    jmp .out
.invalid_access:
    test r13d,r13d
    jz .bad                      ; no virtual launch without actual initial MAC
    mov qword [rel a1_dell_facts_state],2
    mov eax,1                    ; header/sequence only, payload remains all zero
    jmp .out
.unavailable:
    test r13d,r13d
    jz .bad                      ; absent actual initial identity refuses launch
    call a1df_guard              ; clean MII failure still charges original cost
    test eax,eax
    jnz .bad
    mov rax,[rel a1df_clock]
    mov [r12+24],rax
    mov dword [r12+32],0
    call a1df_clear_words
    mov qword [rel a1_dell_facts_state],2
    mov eax,1
    jmp .out
.bad:
    mov dword [r12+32],0
    call a1df_clear_words
    call a1df_clear_access
    mov qword [rel a1_dell_facts_state],3
    mov eax,2
.out:
    A1DF_LEAVE

a1df_clear_words:
    lea rdi,[r12+48]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    ret

a1df_clear_access:
    lea rdi,[rel a1_dell_facts_access_record]
    xor eax,eax
    mov ecx,16
    cld
    rep stosq
    ret

a1df_guard:
    sub rsp,8
    call a1df_same
    test eax,eax
    jnz .bad
    test r13d,r13d
    jz .parked
    cmp r13d,2
    jne .timer
    call a1_dell_io_guard_exit
    jmp .checked
.timer:
    call a1_dell_io_guard_timer
    jmp .checked
.parked:
    call a1_dell_io_guard_parked
.checked:
    test eax,eax
    jnz .bad
    call tsc_now
    cmp rax,[rel a1df_clock]
    jb .bad
    mov [rel a1df_clock],rax
    call a1df_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1df_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp qword [rel a1_dell_facts_state],4
    jne .bad
    mov rax,[rel a1df_khz]
    cmp rax,[rel tsc_khz]
    jne .bad
    mov rax,[rel a1df_region]
    cmp rax,[rel a1_dell_bar_base]
    jne .bad
    mov rax,[rel a1df_region+8]
    cmp rax,[rel a1_dell_bar_bytes]
    jne .bad
    test r13d,r13d
    jz .binding
    mov eax,52
    cmp r13d,2
    jne .reason
    mov eax,48
.reason:
    cmp [r14+28],eax
    jne .bad
    mov eax,[r14+24]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    mov eax,[r14+28]
    cmp eax,[rel hv_exit_reason]
    jne .bad
    mov rdi,r14
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
.binding:
    lea rdi,[rel a1df_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1df_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    lea rdi,[r12+112]
    lea rsi,[rel a1df_binding]
    mov ecx,256/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1df_registers: db 0,1,2,3,4,5,6,9,10,15

%macro WDATA_BSS_A1_DELL_FACTS 0
alignb 8
a1_dell_facts_state: resq 1
a1df_binding: resb 2312
a1df_config: resb 608
a1df_region: resq 2
a1df_khz: resq 1
a1df_clock: resq 1
a1df_last_attempt: resq 1
a1df_ids: resq 1
a1_dell_facts_record: resb 368
a1df_access_seq: resq 1
a1_dell_facts_access_record: resb 128
%endmacro
WDATA_BSS_DEFER WDATA_BSS_A1_DELL_FACTS
