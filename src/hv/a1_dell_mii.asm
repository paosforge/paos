;; MODULE hv/a1_dell_mii
;; LAYER 5
;; EXPORTS a1_dell_mii_read_parked, a1_dell_mii_read_timer, a1_dell_mii_state
;; IMPORTS hv/a1_dell_io_guard, hv/driver_domain_dell_prepare, hv/driver_domain_dell_owner, hv/a1_dell_bar, hv/vmx, bus/hal, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired native READ-only PHY2 common-MII transaction, EDI register (full RDI
; validated), no guest input or dispatcher. Return EAX0/EDX actual word only
; after verified SWFLAG release;1 unavailable with no uncertain custody;2 sticky
; terminal/held, EDX0. Neither result is a complete fresh A1VF snapshot.
; Native timer entry requires an ALREADY OPEN actual reason52 owner window;
; it never opens/renews one. Parked entry uses original preparation budget.
; No PHY write/page31/vendor/ME/ULP/reset/power operation. The only MAC writes
; are EXTCNF_CTRL SWFLAG and MDIC READ. Every primitive has before/after guard.

%macro A1DM_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,3048
    mov r12,rsp
%endmacro
%macro A1DM_LEAVE 0
    add rsp,3048
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_mii_read_parked:
    xor eax,eax
    jmp a1dm_enter
a1_dell_mii_read_timer:
    mov eax,1
a1dm_enter:
    A1DM_ENTER
    mov r13d,eax
    mov r14,rdi
    cmp qword [rel a1_dell_mii_state],0
    jne .terminal
    pushfq
    pop rax
    test eax,1<<9
    jnz .terminal
    cmp r14,15
    ja .terminal
    mov eax,0x867f               ; exactly common regs0..6,9,10,15
    bt eax,r14d
    jnc .terminal
    mov rdi,r12
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[r12+2312]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    lea rdi,[r12+2920]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [r12+2944],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [r12+2952],rax
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .terminal
    cmp rax,10000000
    ja .terminal
    mov [r12+2960],rax
    mov eax,[rel hv_linux_exits]
    mov [r12+2976],eax
    mov eax,[rel hv_exit_reason]
    mov [r12+2980],eax
    call tsc_now
    mov [r12+2968],rax
    mov qword [rel a1_dell_mii_state],1
    call a1dm_guard
    test eax,eax
    jnz .terminal
    mov ebp,1                   ; invalid/unavailable until exact READ completes
    xor ebx,ebx
    mov dword [r12+3012],0       ; no grant/MDIC command yet
    mov r15d,100
.free:
    mov esi,0xf00
    call a1dm_read
    jc .terminal
    test eax,0x20
    jz .request
    dec r15d
    jz .clean                    ; never requested, never clear another flag
    mov edi,1000
    call a1dm_delay
    jc .terminal
    jmp .free
.request:
    mov edx,eax
    or edx,0x20
    mov esi,0xf00
    call a1dm_write
    jc .terminal                 ; ambiguous physical write: remain held
    mov r15d,1000
.grant:
    mov esi,0xf00
    call a1dm_read
    jc .terminal
    test eax,0x20
    jnz .command
    dec r15d
    jz .release
    mov edi,1000
    call a1dm_delay
    jc .terminal
    jmp .grant
.command:
    mov dword [r12+3012],1       ; later ownership loss is terminal, even timeout
    mov edx,r14d
    shl edx,16
    or edx,(2<<26)|(2<<21)        ; READ, actual qualified PHY address2
    mov [r12+3008],edx
    mov esi,0x20
    call a1dm_write
    jc .terminal
    mov r15d,1920
.poll:
    mov esi,0x20
    call a1dm_read
    jc .terminal
    mov edx,eax
    and edx,0xafff0000           ; all command/address/reserved upper bits exact
    cmp edx,[r12+3008]
    jne .release
    test eax,1<<28
    jnz .ready
    dec r15d
    jz .release
    mov edi,50
    call a1dm_delay
    jc .terminal
    jmp .poll
.ready:
    test eax,1<<30
    jnz .release
    movzx ebx,ax
    xor ebp,ebp
.release:
    mov esi,0xf00
    call a1dm_read
    jc .terminal
    test eax,0x20
    jz .not_owned
    mov edx,eax
    and edx,~0x20                ; preserve current unrelated bits
    mov esi,0xf00
    call a1dm_write
    jc .terminal
    mov esi,0xf00
    call a1dm_read
    jc .terminal
    test eax,0x20
    jnz .terminal               ; ignored release is never success
    jmp .clean
.not_owned:
    ; A request that never granted may have no bit to clear. After an MDIC
    ; command, loss of ownership is uncertain and cannot publish a word.
    cmp dword [r12+3012],0       ; grant timeout only; not MDIC timeout
    jne .terminal
    cmp ebp,1
    jne .terminal
.clean:
    call a1dm_guard              ; original deadline, no renewed baseline
    test eax,eax
    jnz .terminal
    mov qword [rel a1_dell_mii_state],0
    mov eax,ebp
    xor edx,edx
    test eax,eax
    jnz .out
    mov edx,ebx
    jmp .out
.terminal:
    mov qword [rel a1_dell_mii_state],2
    mov eax,2
    xor edx,edx
.out:
    A1DM_LEAVE

; Read only one of the internal fixed MAC offsets, full original UC region.
; Preserve HAL CF before guard callbacks clobber flags, and never accept -1.
a1dm_read:
    sub rsp,8
    mov [r12+3000],esi
    call a1dm_guard
    test eax,eax
    jnz .bad
    lea rdi,[r12+2944]
    mov esi,[r12+3000]
    call hal_mmio_read32
    mov [r12+2992],eax
    setc byte [r12+2996]
    call a1dm_guard
    test eax,eax
    jnz .bad
    cmp byte [r12+2996],0
    jne .bad
    mov eax,[r12+2992]
    cmp eax,-1
    je .bad
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]               ; preserve CF
    ret

a1dm_write:
    sub rsp,8
    mov [r12+3000],esi
    mov [r12+3004],edx
    call a1dm_guard
    test eax,eax
    jnz .bad
    lea rdi,[r12+2944]
    mov esi,[r12+3000]
    mov edx,[r12+3004]
    call hal_mmio_write32
    setc byte [r12+2996]
    call a1dm_guard
    test eax,eax
    jnz .bad
    cmp byte [r12+2996],0
    jne .bad
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]
    ret

; Guarded finite TSC delay. No external unbounded delay or guest clock input.
; Only native fixed50/1000us call sites exist. Original TSC/khz cannot roll back
; or change; a stopped clock eventually refuses after one million iterations.
a1dm_delay:
    sub rsp,8
    mov [r12+3000],edi
    call a1dm_guard
    test eax,eax
    jnz .bad
    mov eax,[r12+3000]
    mul qword [r12+2960]
    test rdx,rdx
    jnz .bad
    mov ecx,1000
    xor edx,edx
    div rcx
    add rax,[r12+2968]
    jc .bad
    mov [r12+3024],rax
    mov ecx,1000000
.spin:
    call tsc_now
    cmp rax,[r12+2968]
    jb .bad
    mov [r12+2968],rax
    cmp rax,[r12+3024]
    jae .done
    pause
    dec ecx
    jnz .spin
    jmp .bad
.done:
    call a1dm_guard
    test eax,eax
    jnz .bad
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]
    ret

a1dm_guard:
    sub rsp,8
    call a1dm_same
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
    cmp rax,[r12+2968]
    jb .bad
    mov [r12+2968],rax
    call a1dm_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dm_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp qword [rel a1_dell_mii_state],1
    jne .bad
    mov rax,[r12+2944]
    cmp rax,[rel a1_dell_bar_base]
    jne .bad
    mov rax,[r12+2952]
    cmp rax,[rel a1_dell_bar_bytes]
    jne .bad
    mov rax,[r12+2960]
    cmp rax,[rel tsc_khz]
    jne .bad
    test r13d,r13d
    jz .binding
    cmp dword [r12+2980],52
    jne .bad
    mov eax,[r12+2976]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    mov eax,[r12+2980]
    cmp eax,[rel hv_exit_reason]
    jne .bad
    lea rdi,[r12+2920]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
.binding:
    mov rdi,r12
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[r12+2312]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%macro WDATA_BSS_A1_DELL_MII 0
alignb 8
a1_dell_mii_state: resq 1
%endmacro
WDATA_BSS_DEFER WDATA_BSS_A1_DELL_MII
