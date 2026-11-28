;; MODULE hv/driver_domain_dell_reset_out
;; LAYER 5
;; EXPORTS nd_dell_reset_out, nd_dell_reset_out_check, nd_dell_reset_out_state, nd_dell_reset_out_result, nd_dell_reset_out_request
;; IMPORTS hv/driver_domain_dell_retire, hv/driver_domain_dell_prepare, hv/driver_domain_dell_owner, hv/a1_reset_i219
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired native continuation of original stopped-owner containment. No args.
; State0 unused,1 outward witness retained,2 refused,3 uncertain. One shot.
; EAX0 witnessed,2 pre-effect refusal,3 possible effect/uncertainty.
; Never restores compatibility context, frees held RAM, renews a window,
; releases an owner, restarts a guest or asserts native network readiness.

nd_dell_reset_out:
    sub rsp,8
    cmp dword [rel nd_dell_reset_out_state],0
    jne .repeat
    mov dword [rel nd_dell_reset_out_state],2
    call a1dx_states
    test eax,eax
    jnz .repeat                    ; no imported leaf on invalid native state
    mov dword [rel a1dx_open],1    ; existing window, never create another
%macro A1DX_COPY 3
    lea rdi,[rel %1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    rep movsq
%endmacro
    A1DX_COPY a1dx_binding,nd_dell_retire_binding,2312
    A1DX_COPY a1dx_config,nd_dell_retire_config,608
    A1DX_COPY a1dx_window,nd_dell_retire_window,24
    A1DX_COPY a1dx_inbound,nd_dell_prepare_reset_in,256
    call a1dx_request
    mov dword [rel a1dx_initialized],1
    call a1dx_sources
    test eax,eax
    jnz .refused
    call a1dx_in_witness
    test eax,eax
    jnz .refused
    call nd_dell_retire_check
    test eax,eax
    jnz .refused
    call a1dx_sources             ; imported observation cannot replace sources
    test eax,eax
    jnz .refused
    mov dword [rel nd_dell_reset_out_state],3 ; BEFORE possible reset effect
    lea rdi,[rel nd_dell_reset_out_request]
    lea rsi,[rel a1dx_work]
    mov edx,256
    call a1_reset_i219_phase
    test eax,eax
    jnz .uncertain
    call a1dx_sources
    test eax,eax
    jnz .uncertain
    call a1dx_out_witness
    test eax,eax
    jnz .uncertain
    A1DX_COPY nd_dell_reset_out_result,a1dx_work,256
    call a1dx_validate
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_reset_out_state],1
    xor eax,eax
    jmp .out
.refused:
    cmp dword [rel a1dx_open],0
    je .repeat
    call nd_dell_owner_close_return
.repeat:
    mov eax,2
    jmp .out
.uncertain:
    mov dword [rel nd_dell_reset_out_state],3
    call nd_dell_owner_close_return
    mov eax,3
.out:
    add rsp,8
    ret

; Read-only retained-witness check. Any loss is terminal and closes the window.
nd_dell_reset_out_check:
    sub rsp,8
    cmp dword [rel nd_dell_reset_out_state],1
    jne .no
    call a1dx_validate
    test eax,eax
    jnz .lost
    xor eax,eax
    jmp .out
.lost:
    mov dword [rel nd_dell_reset_out_state],3
    call nd_dell_owner_close_return
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dx_validate:
    sub rsp,8
    call a1dx_sources
    test eax,eax
    jnz .out
    call nd_dell_retire_check     ; actual clock/owner/IRQ/Intel/PCI reobservation
    test eax,eax
    jnz .out
    call a1dx_sources             ; no imported observation after final sources
    test eax,eax
    jnz .out
    lea rdi,[rel nd_dell_reset_out_result]
    lea rsi,[rel a1dx_work]
    mov ecx,256/8
    cld
    repe cmpsq
    jne .no
    call a1dx_out_witness
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dx_states:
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
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; All expected bytes are frozen before any imported observation. Neither the
; original inbound record nor any prepared/live source may be learned again.
a1dx_sources:
    sub rsp,8
    call a1dx_states
    test eax,eax
    jnz .out
%macro A1DX_EQUAL 3
    lea rdi,[rel %1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    repe cmpsq
    jne .no
%endmacro
    A1DX_EQUAL a1dx_binding,nd_dell_retire_binding,2312
    A1DX_EQUAL a1dx_binding,nd_dell_prepare_binding,2312
    A1DX_EQUAL a1dx_binding,nd_dell_owner_binding,2312
    A1DX_EQUAL a1dx_config,nd_dell_retire_config,608
    A1DX_EQUAL a1dx_config,nd_dell_prepare_config,608
    A1DX_EQUAL a1dx_window,nd_dell_retire_window,24
    A1DX_EQUAL a1dx_window,nd_dell_return_window,24
    A1DX_EQUAL a1dx_inbound,nd_dell_prepare_reset_in,256
    cmp dword [rel a1dx_initialized],1
    jne .no
    A1DX_EQUAL a1dx_request_frozen,nd_dell_reset_out_request,320
    A1DX_EQUAL a1dx_map_frozen,a1dx_map,64
    cmp dword [rel a1dx_scope],0xfe
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

; Copy original request, changing only the native final-return ABI fields and
; private resident addresses. The end/reserve belong to the SAME return window.
a1dx_request:
    A1DX_COPY nd_dell_reset_out_request,a1dx_binding+1872,320
    A1DX_COPY a1dx_map,a1dx_binding+2192,64
    mov dword [rel nd_dell_reset_out_request+4],(320<<16)|2
    mov dword [rel nd_dell_reset_out_request+12],5
    mov dword [rel nd_dell_reset_out_request+20],3
    mov rax,[rel a1dx_window+8]
    mov [rel nd_dell_reset_out_request+64],rax
    mov rax,[rel a1dx_window+16]
    mov [rel nd_dell_reset_out_request+80],rax
    mov dword [rel a1dx_scope],0xfe
    lea rax,[rel a1dx_scope]
    mov [rel nd_dell_reset_out_request+104],rax
    mov dword [rel a1dx_map+36],3
    lea rax,[rel a1dx_map]
    mov [rel nd_dell_reset_out_request+112],rax
    lea rax,[rel a1dx_binding]
    mov [rel nd_dell_reset_out_request+128],rax
%macro A1DX_HASH 2
    A1DX_COPY nd_dell_reset_out_request+%1,a1dx_binding+384+%2,32
%endmacro
    A1DX_HASH 136,80
    A1DX_HASH 168,48
    A1DX_HASH 200,112
    A1DX_HASH 232,144
    A1DX_HASH 264,176
    A1DX_COPY a1dx_request_frozen,nd_dell_reset_out_request,320
    A1DX_COPY a1dx_map_frozen,a1dx_map,64
    ret

a1dx_in_witness:
    lea rdi,[rel a1dx_inbound]
    mov esi,3
    mov edx,4
    xor ecx,ecx
    jmp a1dx_witness

a1dx_out_witness:
    lea rdi,[rel a1dx_work]
    mov esi,5
    mov edx,6
    mov ecx,1
    jmp a1dx_witness

; Essential raw MAC2 witness joins, no summary-only or inbound substitution.
; EDI record,ESI op,EDX phase,ECX whether to require original return-window TSC.
a1dx_witness:
    cmp dword [rdi],0x53523141
    jne .no
    cmp dword [rdi+4],(256<<16)|2
    jne .no
    cmp dword [rdi+8],0x20001
    jne .no
    cmp [rdi+12],esi
    jne .no
    cmp dword [rdi+16],0
    jne .no
    cmp [rdi+20],edx
    jne .no
    cmp dword [rdi+24],7
    jne .no
    cmp dword [rdi+28],0
    jne .no
    cmp dword [rdi+32],0xfe
    jne .no
%macro A1DX_JOIN 2
    mov rax,[rel a1dx_binding+%2]
    cmp [rdi+%1],rax
    jne .no
%endmacro
    A1DX_JOIN 40,8
    A1DX_JOIN 48,16
    A1DX_JOIN 56,32
    A1DX_JOIN 64,24
    cmp dword [rdi+224],0x3243414d
    jne .no
    cmp dword [rdi+228],31
    jne .no
    test dword [rdi+232],1<<9
    jnz .no
    test dword [rdi+236],32
    jnz .no
    cmp dword [rdi+192],0x10000008
    jne .no
    test dword [rdi+196],1<<9
    jz .no
    mov rax,[rdi+240]
    test rax,rax
    jz .no
    mov rdx,[rdi+248]
    sub rdx,rax
    jc .no
    mov r8,[rel a1dx_binding+72]
    test r8,r8
    jz .no
    imul r8,20
    jo .no
    cmp rdx,r8
    jb .no
    test ecx,ecx
    jz .yes
    cmp rax,[rel a1dx_window]
    jb .no
    mov rdx,[rel a1dx_window+8]
    sub rdx,[rdi+248]
    jc .no
    cmp rdx,[rel a1dx_window+16]
    jbe .no                     ; strict remaining reserve, same fixed deadline
.yes:
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_reset_out 0
alignb 8
nd_dell_reset_out_state: resd 1
a1dx_open: resd 1
a1dx_initialized: resd 1
a1dx_scope: resd 1
nd_dell_reset_out_result: resb 256
nd_dell_reset_out_request: resb 320
a1dx_request_frozen: resb 320
a1dx_map: resb 64
a1dx_map_frozen: resb 64
a1dx_binding: resb 2312
a1dx_config: resb 608
a1dx_window: resb 24
a1dx_inbound: resb 256
a1dx_work: resb 256
%endmacro
WDATA_BSS_DEFER WDATA_dell_reset_out
