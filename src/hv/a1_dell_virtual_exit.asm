;; MODULE hv/a1_dell_virtual_exit
;; LAYER 5
;; EXPORTS a1_dell_virtual_init, a1_dell_virtual_exit, a1_dell_virtual_timer, a1_dell_virtual_abort, a1_dell_virtual_exit_state
;; IMPORTS hv/a1_dell_capture, hv/a1_dell_completion, hv/a1_dell_facts, hv/a1_dell_io_guard, hv/a1_i219_virtual, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired no-argument native controller. init parked EAX0 success/2 terminal.
; exit/timer EAX1 serviced/2 terminal, NOT launch/resume/ready authority.
; All virtual CPU completions require actual capture/decode, current facts,
; successful virtual operation and checked immutable CPU completion. No guest
; MDIO, physical data forwarding, EPT grant, DMA permission or lifecycle reset.
; State0 unused,4 active IF0 serialized,1 initialized,3 sticky terminal.

%macro A1DV_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DV_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_virtual_init:
    A1DV_ENTER
    cmp dword [rel a1_dell_virtual_exit_state],0
    jne .bad
    mov dword [rel a1_dell_virtual_exit_state],4
    call a1dv_if0
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dv_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,256/8
    cld
    rep movsq
    call a1dv_same
    test eax,eax
    jnz .bad
    call a1_dell_facts_init
    test eax,eax
    jnz .bad
    call a1dv_same
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dv_plan]
    lea rsi,[rel a1_dell_facts_access_record]
    mov edx,128
    call a1_i219_virtual_init
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1dv_same
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_virtual_exit_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1dv_terminal
.out:
    A1DV_LEAVE

a1_dell_virtual_exit:
    A1DV_ENTER
    call a1dv_begin
    test eax,eax
    jnz .bad
    call a1_dell_capture
    cmp eax,1
    jne .bad
    call a1_dell_completion_decode_virtual
    cmp eax,1
    jne .bad
    lea rdi,[rel a1dv_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    rep movsq
    call a1dv_exit_check
    test eax,eax
    jnz .bad
    call a1_dell_facts_access
    cmp eax,1                       ; valid0 and explicit invalid1 both usable
    ja .bad                         ; virtual model gives truthful zero/error
    call a1dv_exit_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dv_plan]
    lea rsi,[rel a1_dell_facts_access_record]
    mov edx,[rel a1dv_record+264]
    mov ecx,[rel a1dv_record+268]
    mov r8d,[rel a1dv_record+280]
    call a1_i219_virtual_access
    cmp eax,1
    jne .bad
    mov ebx,edx
    call a1dv_exit_check
    test eax,eax
    jnz .bad
    mov edi,ebx
    call a1_dell_completion_apply
    cmp eax,1
    jne .bad
    mov dword [rel a1_dell_virtual_exit_state],1
    mov eax,1
    jmp .out
.bad:
    call a1dv_terminal
.out:
    A1DV_LEAVE

a1_dell_virtual_timer:
    A1DV_ENTER
    call a1dv_begin
    test eax,eax
    jnz .bad
    call nd_dell_owner_open_timer
    test eax,eax
    jnz .bad
    call a1_dell_facts_poll
    cmp eax,1
    jbe .checked
    cmp eax,3                       ; not due preserves exact old sample
    jne .bad
.checked:
    call a1_dell_io_guard_timer
    test eax,eax
    jnz .bad
    call a1dv_same
    test eax,eax
    jnz .bad
    call nd_dell_owner_close_exit
    mov dword [rel a1_dell_virtual_exit_state],1
    mov eax,1
    jmp .out
.bad:
    call a1dv_terminal
.out:
    A1DV_LEAVE

a1dv_begin:
    sub rsp,8
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    mov dword [rel a1_dell_virtual_exit_state],4
    call a1dv_if0
    test eax,eax
    jnz .bad
    call a1dv_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dv_same:
    cmp dword [rel a1_dell_virtual_exit_state],4
    jne .bad
    lea rdi,[rel a1dv_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,256/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dv_plan]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,256/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1dv_exit_check:
    sub rsp,8
    call a1dv_if0
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_exit
    test eax,eax
    jnz .bad
    call a1dv_same
    test eax,eax
    jnz .bad
    call a1_dell_capture_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dv_record]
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

a1dv_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_dell_virtual_abort:
a1dv_terminal:
    sub rsp,8
    mov dword [rel a1_dell_virtual_exit_state],3
    call a1_dell_capture_close
    mov eax,2
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_virtual_exit 0
alignb 16
a1dv_plan: resb 256
a1dv_record: resb 384
a1_dell_virtual_exit_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_virtual_exit
