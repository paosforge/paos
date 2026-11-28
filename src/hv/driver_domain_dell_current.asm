;; MODULE hv/driver_domain_dell_current
;; LAYER 5
;; EXPORTS nd_dell_current
;; IMPORTS hv/driver_domain, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/driver_domain_dell_activate, hv/driver_domain_dell_start, hv/a1_dell_route, hv/vmx
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native live observation, 1 current / 0 refused. No caller authority input.
; Serialize the BSP observation and restore the caller's exact flags. The
; complete original owner is frozen before callbacks and compared afterwards.
; Closed-exit checks open no window and authorize no MMIO, DMA or release.

nd_dell_current:
    pushfq
    cli
    push rbx
    push r12
    push r13
    sub rsp,2312
    mov r12,rsp
    call a1dcu_local
    test eax,eax
    jz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    call nd_dell_owner_check_resume
    test eax,eax
    jnz .no
    call a1_dell_route_pic_owned
    cmp eax,1
    jne .no
    ; No imported call follows these original-byte/native-state joins.
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .no
    mov rdi,r12
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .no
    call a1dcu_local
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,2312
    pop r13
    pop r12
    pop rbx
    popfq
    ret

a1dcu_local:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    cmp dword [rel nd_mode],1
    jne .no
    cmp dword [rel nd_state],2
    jne .no
    cmp dword [rel nd_attached],1
    jne .no
    cmp dword [rel nd_dell_start_state],1
    jne .no
    cmp dword [rel nd_dell_prepare_state],1
    jne .no
    cmp dword [rel nd_dell_activate_state],1
    jne .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp dword [rel nd_bdf],0xfe
    jne .no
    cmp dword [rel nd_devices],0x8007
    jne .no
    cmp dword [rel vm_profile_live_devices],0x8007
    jne .no
    cmp dword [rel nd_terminal],0
    jne .no
    cmp dword [rel nd_released],0
    jne .no
    cmp dword [rel nd_fault],0
    jne .no
    cmp byte [rel hv_linux_running],1
    jne .no
    cmp byte [rel hv_linux_vmx_live],1
    jne .no
    cmp byte [rel hv_linux_start_active],1
    jne .no
    cmp byte [rel hv_linux_run_req],0
    jne .no
    cmp byte [rel hv_linux_stop_req],0
    jne .no
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .no
%macro A1DCU_SAME 2
    mov rax,[rel %1]
    cmp rax,[rel nd_dell_owner_binding+%2]
    jne .no
%endmacro
    A1DCU_SAME hv_linux_ram,48
    A1DCU_SAME hv_linux_ram_bytes,56
    A1DCU_SAME nd_profile,256
    A1DCU_SAME hv_ops_active,264
    A1DCU_SAME hv_linux_region,272
    A1DCU_SAME hv_linux_region_capacity,280
    A1DCU_SAME hv_linux_mb_gen,288
    A1DCU_SAME hv_linux_mb_token,296
    A1DCU_SAME hv_linux_region_resident,304
    A1DCU_SAME nd_generation,344
    A1DCU_SAME nd_attempt,352
%unmacro A1DCU_SAME 2
%macro A1DCU_PAIR 2
    mov rax,[rel %1]
    cmp rax,[rel %2]
    jne .no
%endmacro
    A1DCU_PAIR nd_backend,hv_ops_active
    A1DCU_PAIR nd_ram,hv_linux_ram
    A1DCU_PAIR nd_ram_bytes,hv_linux_ram_bytes
    A1DCU_PAIR nd_region,hv_linux_region
    A1DCU_PAIR nd_capacity,hv_linux_region_capacity
    A1DCU_PAIR nd_profile,vm_profile_active
%unmacro A1DCU_PAIR 2
    mov eax,[rel hv_linux_start_consumed]
    cmp rax,[rel nd_generation]
    jne .no
    cmp eax,[rel hv_linux_start_gen]
    jne .no
    cmp eax,[rel vm_profile_gen]
    jne .no
    cmp dword [rel vm_profile_dev_mask],0x8007
    jne .no
    mov rax,[rel nd_profile]
    test rax,rax
    jz .no
    cmp dword [rax+VP_DEVICES],0x8007
    jne .no
    cmp dword [rax+VP_VCPUS],1
    jne .no
    lea rdi,[rel nd_nonce]
    lea rsi,[rel nd_dell_owner_binding+360]
    mov ecx,17
    cld
    repe cmpsb
    jne .no
    mov eax,1
    ret
.no:
    xor eax,eax
    ret
