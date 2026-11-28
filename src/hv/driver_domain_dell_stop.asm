;; MODULE hv/driver_domain_dell_stop
;; LAYER 5
;; EXPORTS nd_dell_backend_stopped, nd_dell_stop_state
;; IMPORTS hv/driver_domain, hv/driver_domain_dell_start, hv/driver_domain_dell_prepare, hv/driver_domain_dell_activate, hv/driver_domain_dell_owner, hv/driver_domain_dell_quiesce, hv/driver_domain_dell_retire, hv/a1_dell_route, hv/a1_service_selection, boot/native_driver_gate, hv/guestpower, hv/vmx
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Original attached sole-NIC terminal, no caller authority arguments.
; Serialize the actual CPU-off boundary, quiesce old producers, observe BME
; off and complete the held Intel context block before guest RAM can retire.
; The requester, original eight Intel pages and all cold-start latches remain
; reserved. No host rebind, root restore, outward reset or native network-ready
; claim. nd_released refers to this guest's RAM custody, not requester release.
; stop_state0 unused/4 busy/1 contained retirement/3 uncertain. No second try.
; EAX0 retired,2 unrelated/already terminal,3 quarantine with RAM still held.

nd_dell_backend_stopped:
    pushfq
    cli
    push rbx
    push r12
    push r13
    sub rsp,2312
    mov r12,rsp
    mov r13d,[rel nd_state]
    cmp r13d,1
    jb .unrelated
    cmp r13d,3
    ja .unrelated
    mov eax,[rel hv_linux_start_consumed]
    cmp rax,[rel nd_generation]
    jne .unrelated                    ; never spend another START's terminal
    cmp eax,[rel hv_linux_start_gen]
    jne .uncertain
    cmp dword [rel nd_dell_stop_state],0
    jne .uncertain
    mov dword [rel nd_dell_stop_state],4
    cmp byte [rel hv_linux_running],0
    jne .uncertain
    cmp byte [rel hv_linux_vmx_live],0
    jne .uncertain
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .uncertain
    mov dword [rel nd_terminal],1
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    call nd_dell_owner_check_stopped_custody
    test eax,eax
    jnz .uncertain
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    call nd_dell_quiesce
    test eax,eax
    jnz .uncertain
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    cmp dword [rel nd_dell_quiesce_state],1
    jne .uncertain
    cmp dword [rel a1_dell_route_state],3
    jne .uncertain
    call nd_dell_retire                ; BME-off readback, then cache-completed block
    test eax,eax
    jnz .uncertain
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    call nd_dell_retire_check          ; same original bounded return window
    test eax,eax
    jnz .uncertain
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    cmp dword [rel nd_dell_stop_state],4
    jne .uncertain
    cmp dword [rel nd_dell_retire_state],1
    jne .uncertain
    cmp dword [rel nd_dell_return_state],1
    jne .uncertain
    cmp dword [rel nd_dell_quiesce_state],1
    jne .uncertain
    cmp dword [rel a1_dell_route_state],3
    jne .uncertain
    mov rdi,r12
    lea rsi,[rel nd_dell_retire_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .uncertain
    lea rdi,[rel nd_dell_retire_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .uncertain
    lea rdi,[rel nd_dell_retire_window]
    lea rsi,[rel nd_dell_return_window]
    mov ecx,3
    repe cmpsq
    jne .uncertain
    call nd_dell_quiesce_check_local   ; callback-free final producer fence
    test eax,eax
    jnz .uncertain
    call nd_dell_owner_close_return    ; local close, never another observation
    test eax,eax
    jnz .uncertain
    cmp dword [rel nd_dell_return_state],3
    jne .uncertain
    ; No imported observation follows the last native/frozen-source join.
    call a1dstp_sources
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_stop_state],1
    mov dword [rel nd_released],1
    mov byte [rel hv_linux_stop_req],0
    mov dword [rel nd_state],4         ; allocator allowed only after containment
    call guestpower_retired           ; passive clean marker, not custody authority
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_stop_state],3
    mov dword [rel nd_state],6
    mov byte [rel hv_linux_stop_req],1
    call a1_dell_route_abort
    call nd_dell_owner_close_return
    mov eax,3
    jmp .out
.unrelated:
    mov eax,2
.out:
    add rsp,2312
    pop r13
    pop r12
    pop rbx
    popfq
    ret

; Callback-free original binding/native allocator/profile/policy join. The
; complete stopped-owner query separately validates its allocator contents.
a1dstp_sources:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    cmp dword [rel nd_dell_stop_state],4
    jne .no
    cmp r13d,2
    je .state
    cmp r13d,3
    jne .no
.state:
    cmp [rel nd_state],r13d
    jne .no
    cmp dword [rel nd_mode],1
    jne .no
    cmp dword [rel nd_attached],1
    jne .no
    cmp dword [rel nd_terminal],1
    jne .no
    cmp dword [rel nd_released],0
    jne .no
    cmp dword [rel nd_fault],1
    ja .no
    cmp byte [rel hv_linux_stop_req],1
    ja .no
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
    cmp byte [rel hv_linux_running],0
    jne .no
    cmp byte [rel hv_linux_vmx_live],0
    jne .no
    cmp byte [rel hv_linux_start_active],1
    jne .no
    cmp byte [rel hv_linux_run_req],0
    jne .no
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .no
    cmp qword [rel native_driver_selected_policy],1
    jne .no
    cmp dword [rel a1_service_state],1
    jne .no
    cmp dword [rel a1_service_guest],0xfe
    jne .no
    cmp dword [rel a1_service_control],-1
    jne .no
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
%macro A1DSTP_SAME 2
    mov rax,[rel %1]
    cmp rax,[r12+%2]
    jne .no
%endmacro
    A1DSTP_SAME hv_linux_ram,48
    A1DSTP_SAME hv_linux_ram_bytes,56
    A1DSTP_SAME nd_profile,256
    A1DSTP_SAME hv_ops_active,264
    A1DSTP_SAME hv_linux_region,272
    A1DSTP_SAME hv_linux_region_capacity,280
    A1DSTP_SAME hv_linux_mb_gen,288
    A1DSTP_SAME hv_linux_mb_token,296
    A1DSTP_SAME hv_linux_region_resident,304
    A1DSTP_SAME nd_generation,344
    A1DSTP_SAME nd_attempt,352
%unmacro A1DSTP_SAME 2
%macro A1DSTP_PAIR 2
    mov rax,[rel %1]
    cmp rax,[rel %2]
    jne .no
%endmacro
    A1DSTP_PAIR nd_backend,hv_ops_active
    A1DSTP_PAIR nd_ram,hv_linux_ram
    A1DSTP_PAIR nd_ram_bytes,hv_linux_ram_bytes
    A1DSTP_PAIR nd_region,hv_linux_region
    A1DSTP_PAIR nd_capacity,hv_linux_region_capacity
    A1DSTP_PAIR nd_profile,vm_profile_active
%unmacro A1DSTP_PAIR 2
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
    lea rsi,[r12+360]
    mov ecx,17
    cld
    repe cmpsb
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_stop 0
alignb 8
nd_dell_stop_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_stop
