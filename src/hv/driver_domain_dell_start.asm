;; MODULE hv/driver_domain_dell_start
;; LAYER 5
;; EXPORTS nd_dell_start, nd_dell_start_state
;; IMPORTS hv/driver_domain, hv/driver_domain_dell_prepare, hv/driver_domain_dell_activate, hv/driver_domain_dell_owner, hv/a1_dell_io_guard, hv/a1_dell_route, hv/vmx
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Original loader composition, guarded sole-NIC caller; no image include yet.
; RDI=actual loader SLAT root, never a permission flag or replacement plan.
; 0 attachment published (NOT guest running),2 no-effect refusal,3 retained
; uncertain custody. One shot. Preparation/activation own physical authority.
; After a possible preparation effect, every failure retains guest RAM via
; native quarantine6 and explicit attached custody; no legacy release path.
; Boot-only policy/requester reservation and all cold-start latches untouched.

nd_dell_start:
    push rbx
    push r12
    sub rsp,8
    mov r12,rdi
    cmp dword [rel nd_dell_start_state],0
    jne .refused
    mov dword [rel nd_dell_start_state],2
    pushfq
    pop rax
    test eax,1<<9
    jnz .refused
    cmp dword [rel nd_state],1
    jne .refused
    cmp dword [rel nd_mode],1
    jne .refused
    cmp dword [rel nd_attached],0
    jne .refused
    cmp dword [rel nd_dell_activate_state],0
    jne .uncertain                ; an older activation may already own DMA
    cmp dword [rel nd_dell_prepare_state],2
    je .refused                   ; explicit prior no-effect refusal only
    cmp dword [rel nd_dell_prepare_state],0
    jne .uncertain                ; pre-existing/unknown physical custody
    mov rax,[rel hv_linux_region]
    add rax,0x2000
    jc .refused
    cmp rax,r12
    jne .refused
    mov dword [rel nd_dell_start_state],4
    mov rdi,r12
    call nd_dell_prepare
    test eax,eax
    jnz .prepare_failed
    cmp dword [rel nd_dell_prepare_state],1
    jne .uncertain
    lea rdi,[rel a1dst_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    call nd_dell_activate
    test eax,eax
    jnz .uncertain
    call a1_dell_io_guard_activated
    test eax,eax
    jnz .uncertain
    call a1dst_final               ; no imported callback after this join
    test eax,eax
    jnz .uncertain
    mov rax,[rel a1dst_binding+256+8]
    mov [rel nd_backend],rax
    mov rax,[rel a1dst_binding+48]
    mov [rel nd_ram],rax
    mov rax,[rel a1dst_binding+56]
    mov [rel nd_ram_bytes],rax
    mov rax,[rel a1dst_binding+256+16]
    mov [rel nd_region],rax
    mov rax,[rel a1dst_binding+256+24]
    mov [rel nd_capacity],rax
    mov dword [rel nd_attached],1
    mov dword [rel vm_profile_live_devices],0x8007
    mov dword [rel nd_dell_start_state],1
    mov dword [rel nd_state],2      ; final publication, not a running receipt
    xor eax,eax
    jmp .out
.prepare_failed:
    ; Only the primitive's explicit no-effect refusal can take ordinary
    ; loader retirement. Unknown status/state always retains all custody.
    cmp eax,2
    jne .uncertain
    cmp dword [rel nd_dell_prepare_state],2
    jne .uncertain
    cmp dword [rel nd_dell_activate_state],0
    jne .uncertain
    mov dword [rel nd_dell_start_state],2
.refused:
    mov eax,2
    jmp .out
.uncertain:
    mov dword [rel nd_dell_start_state],3
    mov dword [rel nd_attached],1
    mov byte [rel hv_linux_stop_req],1
    mov dword [rel nd_state],6      ; RAM release must retain this generation
    call a1_dell_route_abort       ; service closure never claims device undo
    mov eax,3
.out:
    add rsp,8
    pop r12
    pop rbx
    ret

; Complete original binding and actual native tuple, after the LAST callback.
a1dst_final:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel nd_dell_start_state],4
    jne .bad
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    cmp dword [rel nd_dell_activate_state],1
    jne .bad
    cmp dword [rel nd_dell_owner_state],1
    jne .bad
    lea rdi,[rel a1dst_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dst_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    cmp dword [rel nd_state],1
    jne .bad
    cmp dword [rel nd_mode],1
    jne .bad
    cmp dword [rel nd_bdf],0xfe
    jne .bad
    cmp dword [rel nd_devices],0x8007
    jne .bad
    cmp dword [rel nd_attached],0
    jne .bad
    cmp dword [rel nd_terminal],0
    jne .bad
    cmp dword [rel nd_released],0
    jne .bad
    cmp dword [rel nd_fault],0
    jne .bad
    cmp dword [rel vm_profile_live_devices],7
    jne .bad
    cmp byte [rel hv_linux_running],0
    jne .bad
    cmp byte [rel hv_linux_vmx_live],0
    jne .bad
    cmp byte [rel hv_linux_start_active],1
    jne .bad
    cmp byte [rel hv_linux_run_req],0
    jne .bad
    cmp byte [rel hv_linux_stop_req],0
    jne .bad
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .bad
    mov rax,[rel a1dst_binding+256+56]
    cmp rax,r12
    jne .bad
%macro A1DST_SAME 2
    mov rax,[rel %1]
    cmp rax,[rel a1dst_binding+%2]
    jne .bad
%endmacro
    A1DST_SAME hv_linux_ram,48
    A1DST_SAME hv_linux_ram_bytes,56
    A1DST_SAME nd_profile,256
    A1DST_SAME hv_ops_active,264
    A1DST_SAME hv_linux_region,272
    A1DST_SAME hv_linux_region_capacity,280
    A1DST_SAME hv_linux_mb_gen,288
    A1DST_SAME hv_linux_mb_token,296
    A1DST_SAME hv_linux_region_resident,304
    A1DST_SAME nd_generation,344
    A1DST_SAME nd_attempt,352
%unmacro A1DST_SAME 2
    mov eax,[rel hv_linux_start_consumed]
    cmp rax,[rel nd_generation]
    jne .bad
    cmp eax,[rel hv_linux_start_gen]
    jne .bad
    cmp eax,[rel vm_profile_gen]
    jne .bad
    mov rax,[rel nd_profile]
    cmp rax,[rel vm_profile_active]
    jne .bad
    test rax,rax
    jz .bad
    cmp dword [rel vm_profile_dev_mask],0x8007
    jne .bad
    cmp dword [rax+VP_DEVICES],0x8007
    jne .bad
    cmp dword [rax+VP_VCPUS],1
    jne .bad
    lea rdi,[rel nd_nonce]
    lea rsi,[rel a1dst_binding+360]
    mov ecx,17
    cld
    repe cmpsb
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_start 0
alignb 8
nd_dell_start_state: resd 1
alignb 8
a1dst_binding: resb 2312
%endmacro
WDATA_BSS_DEFER WDATA_dell_start
