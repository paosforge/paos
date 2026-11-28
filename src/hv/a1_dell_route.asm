;; MODULE hv/a1_dell_route
;; LAYER 5
;; EXPORTS a1_dell_route_pic_owned, a1_dell_route_init, a1_dell_route_ept, a1_dell_route_timer, a1_dell_route_state, a1_dell_route_abort
;; IMPORTS hv/a1_dell_bar, hv/a1_dell_virtual_exit, hv/a1_dell_virtual_full, hv/a1_dell_data_exit, hv/a1_dell_pci, hv/vmx
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Actual sole-NIC VMX routing, no caller-selected offset or operation.
; init parked0success/2terminal (no lifecycle caller yet); exit/timer0unowned,
; 1serviced/2terminal. State0unused,4busy,1ready,3sticky terminal. No PCI/BME,
; IRQ, page grant, launch/ready, restart, share-back or retirement authority.
; A checked initial GPA chooses disjoint decoders, never authorizes an effect:
; the selected executor captures/rechecks the entire native exit independently.
; Owned or uncertain failures MUST NOT reach legacy physical-page service.
; Full virtual allowlist is private; data offsets use the separate head policy.
; Native timer observes ICR once and composes checked PIC delivery.
; pic_owned0 unowned/1 native PIC owns resume/2 terminal; no effect authority.

%macro A1DR_ENTER 0
    push rbx
    sub rsp,16
%endmacro
%macro A1DR_LEAVE 0
    add rsp,16
    pop rbx
    ret
%endmacro

a1_dell_route_init:
    A1DR_ENTER
    cmp dword [rel a1_dell_route_state],0
    jne .bad
    mov dword [rel a1_dell_route_state],4
    call a1dr_if0
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    call a1_dell_virtual_init
    test eax,eax
    jnz .bad
    call a1_dell_data_init
    test eax,eax
    jnz .bad
    call a1_dell_full_init
    test eax,eax
    jnz .bad
    call a1_dell_pci_init
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_route_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1dr_terminal
.out:
    A1DR_LEAVE

a1_dell_route_ept:
    A1DR_ENTER
    cmp dword [rel a1_dell_bar_state],0
    je .unowned
    cmp dword [rel a1_dell_bar_state],1
    jne .bad                         ; uncertainty owns all exits, not a range
    call a1dr_if0
    test eax,eax
    jnz .bad
    mov edi,0x2400                   ; actual full-width guest physical address
    vmread rax,rdi
    jc .bad
    jz .bad
    mov rbx,rax
    mov rdi,rax
    call a1_dell_bar_owns
    test eax,eax
    jz .unowned
    cmp eax,1
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    cmp dword [rel hv_exit_reason],48
    jne .bad
    mov dword [rel a1_dell_route_state],4
    sub rbx,[rel a1_dell_bar_base]     ; not truncated before full ownership
    cmp rbx,0
    je .virtual
    cmp rbx,8
    je .virtual
    cmp rbx,0x20
    je .virtual
    cmp rbx,0x18
    je .virtual
    cmp rbx,0xc0
    je .virtual
    cmp rbx,0xc8
    je .virtual
    cmp rbx,0xd0
    je .virtual
    cmp rbx,0xd8
    je .virtual
    cmp rbx,0x5400
    je .virtual
    cmp rbx,0x5404
    je .virtual
    call a1_dell_data_exit
    jmp .result
.virtual:
    call a1_dell_full_exit
.result:
    cmp eax,1
    jne .bad                         ; no retry, alternate decoder or fallback
    mov dword [rel a1_dell_route_state],1
    mov eax,1
    jmp .out
.unowned:
    xor eax,eax
    jmp .out
.bad:
    call a1dr_terminal
.out:
    A1DR_LEAVE

a1_dell_route_timer:
    A1DR_ENTER
    cmp dword [rel a1_dell_bar_state],0
    je .unowned
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    call a1dr_if0
    test eax,eax
    jnz .bad
    cmp dword [rel hv_exit_reason],52
    jne .bad
    cmp dword [rel a1_dell_data_exit_state],1
    jne .bad
    mov dword [rel a1_dell_route_state],4
    call a1_dell_full_timer
    cmp eax,1
    jne .bad
    mov dword [rel a1_dell_route_state],1
    mov eax,1
    jmp .out
.unowned:
    xor eax,eax
    jmp .out
.bad:
    call a1dr_terminal
.out:
    A1DR_LEAVE

; Keep every generic PIC injector and legacy dataplane outside owned custody.
; A ready original controller is required even though this grants no effect.
a1_dell_route_pic_owned:
    A1DR_ENTER
    cmp dword [rel a1_dell_bar_state],0
    je .unowned
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    call a1dr_if0
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_route_state],4
    call a1_dell_full_check_resume
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_route_state],1
    mov eax,1
    jmp .out
.unowned:
    xor eax,eax
    jmp .out
.bad:
    call a1dr_terminal
.out:
    A1DR_LEAVE

a1dr_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_dell_route_abort:
a1dr_terminal:
    sub rsp,8
    mov dword [rel a1_dell_route_state],3
    call a1_dell_pci_abort
    call a1_dell_full_abort           ; closes IRQ, identity, data and capture too
    mov eax,2
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_route 0
alignb 16
a1_dell_route_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_route
