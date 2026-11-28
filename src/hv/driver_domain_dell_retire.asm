;; MODULE hv/driver_domain_dell_retire
;; LAYER 5
;; EXPORTS nd_dell_retire, nd_dell_retire_check, nd_dell_retire_state, nd_dell_retire_binding, nd_dell_retire_config, nd_dell_retire_window
;; IMPORTS hv/driver_domain_dell_prepare, hv/driver_domain_dell_owner, hv/a1_dell_irq, hv/a1_intel_held, hv/a1_nic_selection, bus/pci_bdf
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native stopped-owner containment, currently unwired. No caller arguments.
; Original stopped custody and the complete producer fence open ONE bounded
; return window; no attach/boot deadline is renewed. Clear only Command.BME,
; read back the exact expected PCI snapshot, then block the held Intel context.
; All eight RAM pages, IRQ fencing and the original owner remain held.
; No outward reset, compatibility restore, release, readiness or reuse here.
; State0unused/1contained/2refused/3uncertain, never retry this operation.
; Return0 contained,2 pre-effect refusal,3 uncertain after possible effects.

nd_dell_retire:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    cmp dword [rel nd_dell_retire_state],0
    jne .repeat
    mov dword [rel nd_dell_retire_state],2
    pushfq
    pop rax
    test eax,1<<9
    jnz .refused
    cmp dword [rel nd_dell_prepare_state],1
    jne .refused
    cmp dword [rel nd_dell_owner_state],1
    jne .refused
    lea rdi,[rel nd_dell_retire_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel nd_dell_retire_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .refused
    lea rdi,[rel nd_dell_retire_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    movzx eax,word [rel nd_dell_retire_config+20]
    cmp ax,[rel nd_dell_retire_config+68]
    jne .refused
    test eax,4
    jnz .refused                 ; expected snapshot never learns live BME
    call nd_dell_owner_open_return
    test eax,eax
    jz .opened
    cmp eax,3
    je .uncertain
    jmp .refused
.opened:
    mov dword [rel a1dr_open],1
    lea rdi,[rel nd_dell_retire_window]
    lea rsi,[rel nd_dell_return_window]
    mov ecx,3
    cld
    rep movsq
    call a1dr_irq
    test eax,eax
    jnz .refused
    call a1dr_observe
    test eax,eax
    jnz .refused
    call a1dr_guard
    test eax,eax
    jnz .refused
    mov dword [rel nd_dell_retire_state],3 ; BEFORE any possible PCI effect
    mov dword [rel a1dr_off],1
    test dword [rel a1dr_command],4
    jz .already_off
    mov edi,0xfe                 ; only the original Dell I219 function
    mov esi,4
    movzx edx,word [rel nd_dell_retire_config+68]
    call pci_bdf_write          ; upper16 zero: never write Status RW1C bits
.already_off:
    call a1dr_observe           ; exact BME-off readback BEFORE context block
    test eax,eax
    jnz .uncertain
    call a1dr_irq
    test eax,eax
    jnz .uncertain
    lea rdi,[rel nd_dell_retire_binding]
    mov esi,256
    lea rdx,[rel nd_dell_retire_window]
    call a1_intel_block_window
    test eax,eax
    jnz .uncertain
    call a1dr_validate
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_retire_state],1
    call a1dr_sources           ; no imported callback after final success
    test eax,eax
    jnz .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_retire_state],3
    call nd_dell_owner_close_return
    mov eax,3
    jmp .out
.refused:
    cmp dword [rel a1dr_open],0
    je .repeat
    call nd_dell_owner_close_return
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

; Read-only reobservation under that SAME original window. Loss of any
; prerequisite is terminal; no PCI/context write, free or second window.
nd_dell_retire_check:
    sub rsp,8
    cmp dword [rel nd_dell_retire_state],1
    jne .no
    call a1dr_validate
    test eax,eax
    jnz .lost
    xor eax,eax
    jmp .out
.lost:
    mov dword [rel nd_dell_retire_state],3
    call nd_dell_owner_close_return
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dr_validate:
    sub rsp,8
    call a1dr_irq
    test eax,eax
    jnz .out
    lea rdi,[rel nd_dell_retire_binding]
    mov esi,256
    lea rdx,[rel nd_dell_retire_window]
    call a1_intel_check_blocked_window
    test eax,eax
    jnz .out
    call a1dr_guard
    test eax,eax
    jnz .out
    call a1dr_observe           ; a late callback cannot reactivate PCI BME
.out:
    add rsp,8
    ret

a1dr_irq:
    sub rsp,8
    call a1dr_guard
    test eax,eax
    jnz .out
    lea rdi,[rel nd_dell_retire_binding]
    mov esi,256
    lea rdx,[rel nd_dell_retire_window]
    call a1_dell_irq_check_window
    test eax,eax
    jnz .out
    call a1dr_guard
.out:
    add rsp,8
    ret

; Compare every snapshot byte. Only live Command.BME may differ BEFORE our
; clear; header and config Command must agree. No Status/capability/topology
; byte is normalized and no fresh capture can replace the expected original.
a1dr_observe:
    sub rsp,8
    call a1dr_guard
    test eax,eax
    jnz .out
    mov rdi,[rel nd_dell_retire_binding+256]
    mov esi,0xfe
    lea rdx,[rel a1dr_fresh]
    mov ecx,608
    call a1_nic_snapshot
    test eax,eax
    jnz .out
    movzx eax,word [rel a1dr_fresh+20]
    cmp ax,[rel a1dr_fresh+68]
    jne .bad
    mov [rel a1dr_command],eax
    cmp dword [rel a1dr_off],0
    je .normalize
    test eax,4
    jnz .bad
.normalize:
    and eax,0xffff-4
    mov [rel a1dr_fresh+20],ax
    mov [rel a1dr_fresh+68],ax
    lea rdi,[rel a1dr_fresh]
    lea rsi,[rel nd_dell_retire_config]
    mov ecx,608/8
    cld
    repe cmpsq
    jne .bad
    call a1dr_guard
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dr_guard:
    sub rsp,8
    call a1dr_sources
    test eax,eax
    jnz .out
    call nd_dell_owner_check_return
    test eax,eax
    jnz .out
    call a1dr_sources
.out:
    add rsp,8
    ret

; Raw protected-source comparisons after the last imported observation.
a1dr_sources:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    cmp dword [rel nd_dell_prepare_state],1
    jne .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp dword [rel nd_dell_return_state],1
    jne .no
    lea rdi,[rel nd_dell_retire_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .no
    lea rdi,[rel nd_dell_retire_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .no
    lea rdi,[rel nd_dell_retire_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .no
    lea rdi,[rel nd_dell_retire_window]
    lea rsi,[rel nd_dell_return_window]
    mov ecx,3
    repe cmpsq
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_retire 0
alignb 8
nd_dell_retire_state: resd 1
a1dr_open: resd 1
a1dr_off: resd 1
a1dr_command: resd 1
nd_dell_retire_binding: resb 2312
nd_dell_retire_config: resb 608
nd_dell_retire_window: resb 24
a1dr_fresh: resb 608
%endmacro
WDATA_BSS_DEFER WDATA_dell_retire
