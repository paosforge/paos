;; MODULE hv/driver_domain_dell_activate
;; LAYER 5
;; EXPORTS nd_dell_activate, nd_dell_activate_state
;; IMPORTS hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_io_guard, hv/a1_dell_route, hv/a1_dell_virtual_full, hv/a1_dell_virtual_exit, hv/a1_dell_data_exit, hv/a1_dell_pci, hv/a1_dell_pio, bus/pci_bdf
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; One parked activation, no caller arguments. Original reset/prepared config,
; owner, installed RAM-only Intel tree, IRQ fence and UC mapping are required.
; Write ONLY original Command with BME set (Status upper16 zero). Actual
; BME-on readback stays on ORIGINAL attach deadline, never an exit window.
; 0 observed,2 pre-effect refusal,3 uncertain; no retry/undo/release/ready.
; No lifecycle caller yet. The caller must retain all custody on any failure.

nd_dell_activate:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    cmp dword [rel nd_dell_activate_state],0
    jne .repeat
    mov dword [rel nd_dell_activate_state],2
    call a1da_if0
    test eax,eax
    jnz .repeat
    call nd_dell_prepare_check_parked
    test eax,eax
    jnz .repeat
    lea rdi,[rel a1da_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1da_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    lea rdi,[rel a1da_reset]
    lea rsi,[rel nd_dell_prepare_reset_in]
    mov ecx,256/8
    rep movsq
    movzx ebx,word [rel a1da_config+20]
    cmp bx,[rel a1da_config+68]
    jne .repeat
    mov eax,ebx
    and eax,0x407
    cmp eax,0x402
    jne .repeat
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .repeat
    call a1da_sources
    test eax,eax
    jnz .repeat
    mov dword [rel nd_dell_activate_state],3 ; BEFORE possible PCI effect
    mov edi,0xfe
    mov esi,4
    mov edx,ebx
    or edx,4                    ; preserve all Command bits, never Status RW1C
    call pci_bdf_write
    call a1_dell_io_guard_activated
    test eax,eax
    jnz .uncertain
    call a1da_sources           ; callback-free original-state comparison
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_activate_state],1
    xor eax,eax
    jmp .out
.uncertain:
    ; The observed state may include BME on. Never guess it clean or retry.
    call a1_dell_route_abort
    mov eax,3
    jmp .out
.repeat:
    mov eax,2
.out:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

a1da_sources:
    sub rsp,8
    call a1da_if0
    test eax,eax
    jnz .bad
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    cmp dword [rel nd_dell_owner_state],1
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_full_state],1
    jne .bad
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    cmp dword [rel a1_dell_data_exit_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    cmp dword [rel a1_dell_pio_state],0
    jne .bad
    lea rdi,[rel a1da_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1da_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1da_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1da_reset]
    lea rsi,[rel nd_dell_prepare_reset_in]
    mov ecx,256/8
    repe cmpsq
    jne .bad
    xor eax,eax
    add rsp,8
    ret
.bad:
    mov eax,2
    add rsp,8
    ret

a1da_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro A1DA_BSS 0
alignb 8
nd_dell_activate_state: resd 1
alignb 8
a1da_binding: resb 2312
a1da_config: resb 608
a1da_reset: resb 256
%endmacro
WDATA_BSS_DEFER A1DA_BSS
