;; MODULE hv/driver_domain_dell_context_return
;; LAYER 5
;; EXPORTS nd_dell_context_return, nd_dell_context_return_check, nd_dell_context_return_state, nd_dell_context_return_binding, nd_dell_context_return_config, nd_dell_context_return_window
;; IMPORTS hv/driver_domain_dell_reset_out, hv/driver_domain_dell_retire, hv/driver_domain_dell_prepare, hv/driver_domain_dell_owner, hv/a1_intel_held, hv/a1_dell_irq, hv/a1_nic_selection
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired original stopped-owner continuation. No arguments or new window.
; Authorize against the actual completed outward reset BEFORE Intel return;
; afterward validate returned state, never re-run a blocked-state4 checker.
; All original RAM/IRQ/producer/owner custody stays held. No native hot rebind,
; BME enable, network-ready, allocator free or START admission follows.
; State0unused/1observed/2refused/3uncertain. One shot, never retry effects.

nd_dell_context_return:
    sub rsp,8
    cmp dword [rel nd_dell_context_return_state],0
    jne .repeat
    mov dword [rel nd_dell_context_return_state],2
    mov dword [rel a1dc_phase],4
    call a1dc_states
    test eax,eax
    jnz .repeat
    mov dword [rel a1dc_open],1
%macro A1DC_COPY 3
    lea rdi,[rel %1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    rep movsq
%endmacro
    A1DC_COPY nd_dell_context_return_binding,nd_dell_retire_binding,2312
    A1DC_COPY nd_dell_context_return_config,nd_dell_retire_config,608
    A1DC_COPY nd_dell_context_return_window,nd_dell_retire_window,24
    A1DC_COPY a1dc_inbound,nd_dell_prepare_reset_in,256
    A1DC_COPY a1dc_outbound,nd_dell_reset_out_result,256
    A1DC_COPY a1dc_request,nd_dell_reset_out_request,320
    call a1dc_sources
    test eax,eax
    jnz .refused
    movzx eax,word [rel nd_dell_context_return_config+20]
    cmp ax,[rel nd_dell_context_return_config+68]
    jne .refused
    test eax,4
    jnz .refused
    call nd_dell_reset_out_check       ; actual original reset + blocked custody
    test eax,eax
    jnz .refused
    call a1dc_sources                 ; freeze before imported authority check
    test eax,eax
    jnz .refused
    call a1dc_irq
    test eax,eax
    jnz .refused
    call a1dc_observe                 ; exact original PCI, BME still off
    test eax,eax
    jnz .refused
    mov dword [rel nd_dell_context_return_state],3 ; BEFORE possible effect
    lea rdi,[rel nd_dell_context_return_binding]
    mov esi,256
    lea rdx,[rel nd_dell_context_return_window]
    call a1_intel_return_window
    test eax,eax
    jnz .uncertain
    mov dword [rel a1dc_phase],5
    call a1dc_validate
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_context_return_state],1
    xor eax,eax
    jmp .out
.refused:
    cmp dword [rel a1dc_open],0
    je .repeat
    call nd_dell_owner_close_return
.repeat:
    mov eax,2
    jmp .out
.uncertain:
    mov dword [rel nd_dell_context_return_state],3
    call nd_dell_owner_close_return
    mov eax,3
.out:
    add rsp,8
    ret

; Read-only observation under the SAME original window. Lost custody is
; terminal; never restore blocked/compatibility mappings or reopen a window.
nd_dell_context_return_check:
    sub rsp,8
    cmp dword [rel nd_dell_context_return_state],1
    jne .no
    call a1dc_validate
    test eax,eax
    jnz .lost
    xor eax,eax
    jmp .out
.lost:
    mov dword [rel nd_dell_context_return_state],3
    call nd_dell_owner_close_return
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dc_validate:
    sub rsp,8
    call a1dc_irq
    test eax,eax
    jnz .out
    lea rdi,[rel nd_dell_context_return_binding]
    mov esi,256
    lea rdx,[rel nd_dell_context_return_window]
    call a1_intel_check_returned_window
    test eax,eax
    jnz .out
    call a1dc_sources
    test eax,eax
    jnz .out
    call a1dc_observe
.out:
    add rsp,8
    ret

a1dc_irq:
    sub rsp,8
    call a1dctx_guard
    test eax,eax
    jnz .out
    lea rdi,[rel nd_dell_context_return_binding]
    mov esi,256
    lea rdx,[rel nd_dell_context_return_window]
    call a1_dell_irq_check_window
    test eax,eax
    jnz .out
    call a1dc_sources
.out:
    add rsp,8
    ret

a1dc_observe:
    sub rsp,8
    call a1dctx_guard
    test eax,eax
    jnz .out
    mov rdi,[rel nd_dell_context_return_binding+256]
    mov esi,0xfe
    lea rdx,[rel a1dc_fresh]
    mov ecx,608
    call a1_nic_snapshot
    test eax,eax
    jnz .out
    ; No normalization: both original Command copies and every snapshot byte.
    movzx eax,word [rel a1dc_fresh+20]
    cmp ax,[rel a1dc_fresh+68]
    jne .no
    test eax,4
    jnz .no
    lea rdi,[rel a1dc_fresh]
    lea rsi,[rel nd_dell_context_return_config]
    mov ecx,608/8
    cld
    repe cmpsq
    jne .no
    call a1dctx_guard
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dctx_guard:
    sub rsp,8
    call a1dc_sources
    test eax,eax
    jnz .out
    call nd_dell_owner_check_return
    test eax,eax
    jnz .out
    call a1dc_sources
.out:
    add rsp,8
    ret

a1dc_states:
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
    cmp dword [rel nd_dell_retire_state],1
    jne .no
    cmp dword [rel nd_dell_reset_out_state],1
    jne .no
    mov eax,[rel a1dc_phase]
    cmp eax,[rel a1_intel_held_state]
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1dc_sources:
    sub rsp,8
    call a1dc_states
    test eax,eax
    jnz .out
%macro A1DC_EQUAL 3
    lea rdi,[rel %1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    repe cmpsq
    jne .no
%endmacro
    A1DC_EQUAL nd_dell_context_return_binding,nd_dell_retire_binding,2312
    A1DC_EQUAL nd_dell_context_return_binding,nd_dell_prepare_binding,2312
    A1DC_EQUAL nd_dell_context_return_binding,nd_dell_owner_binding,2312
    A1DC_EQUAL nd_dell_context_return_config,nd_dell_retire_config,608
    A1DC_EQUAL nd_dell_context_return_config,nd_dell_prepare_config,608
    A1DC_EQUAL nd_dell_context_return_window,nd_dell_retire_window,24
    A1DC_EQUAL nd_dell_context_return_window,nd_dell_return_window,24
    A1DC_EQUAL a1dc_inbound,nd_dell_prepare_reset_in,256
    A1DC_EQUAL a1dc_outbound,nd_dell_reset_out_result,256
    A1DC_EQUAL a1dc_request,nd_dell_reset_out_request,320
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_context_return 0
alignb 8
nd_dell_context_return_state: resd 1
a1dc_open: resd 1
a1dc_phase: resd 1
alignb 8
nd_dell_context_return_binding: resb 2312
nd_dell_context_return_config: resb 608
nd_dell_context_return_window: resb 24
a1dc_inbound: resb 256
a1dc_outbound: resb 256
a1dc_request: resb 320
a1dc_fresh: resb 608
%endmacro
WDATA_BSS_DEFER WDATA_dell_context_return
