;; MODULE hv/driver_domain_dell_quiesce
;; LAYER 5
;; EXPORTS nd_dell_quiesce, nd_dell_quiesce_check, nd_dell_quiesce_check_local, nd_dell_quiesce_state
;; IMPORTS hv/driver_domain_dell_owner, hv/a1_dell_route, hv/guestnet, dev/net/virtio_domain, hv/guest_power
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native stopped-owner network quiescence only. No physical reset/DMA/IRQ,
; class-egress restore, allocator release, boot renewal or public caller.
; EAX0 quiescent,2 pre-effect refusal,3 post-effect uncertainty. State0 unused,
;4 busy,1 quiescent,3 uncertain; never repeat an attempted teardown.

nd_dell_quiesce:
    push rbx
    push r12
    push r13
    cmp dword [rel nd_dell_quiesce_state],0
    jne .no
    call a1dq_if0
    test eax,eax
    jnz .no
    call nd_dell_owner_check_stopped_custody
    test eax,eax
    jnz .no
    call a1dq_transport
    test eax,eax
    jnz .no
    cmp qword [rel hv_guest_power_inflight],0
    jne .no
    mov rax,[rel guestnet_ring_epoch]
    mov rdx,-4
    cmp rax,rdx
    ja .no                         ; all three canonical increments must fit
    add rax,3
    mov [rel a1dq_epoch],rax
    lea rdi,[rel a1dq_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    mov al,[rel domain_capstone_nd]
    mov [rel a1dq_class],al
    mov al,[rel domain_capstone_active]
    mov [rel a1dq_class+1],al
    mov al,[rel domain_egress_bound]
    mov [rel a1dq_class+2],al
    mov dword [rel nd_dell_quiesce_state],4
    mov ebx,4
    call a1_dell_route_abort        ; close services, retain physical custody
    call a1dq_original
    test eax,eax
    jnz .uncertain
    call guestnet_detach
    call a1dq_original
    test eax,eax
    jnz .uncertain
    xor edi,edi
    call guestnet_domain_bind       ; revoke old ring epoch and interrupt owner
    call a1dq_original
    test eax,eax
    jnz .uncertain
    call guestnet_state_zero        ; remove every cached guest ring address
    call a1dq_original
    test eax,eax
    jnz .uncertain
    lea rdi,[rel domain_ctx1]
    call virtio_domain_stop         ; only the checked resident private rings
    test eax,eax
    jnz .uncertain
    call a1dq_original
    test eax,eax
    jnz .uncertain
    call a1dq_ready
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_quiesce_state],1
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_quiesce_state],3
    mov eax,3
    jmp .out
.no:
    mov eax,2
.out:
    pop r13
    pop r12
    pop rbx
    ret

nd_dell_quiesce_check:
    push rbx
    mov ebx,1
    cmp dword [rel nd_dell_quiesce_state],1
    jne .no
    call a1dq_original
    test eax,eax
    jnz .no
    call a1dq_ready
    jmp .out
.no:
    mov eax,2
.out:
    pop rbx
    ret

; Callback-free local network fence only. The native outward owner must have
; separately checked original CPU/allocator custody and its bounded clock.
; This entry deliberately grants no native owner or physical authority.
nd_dell_quiesce_check_local:
    push rbx
    mov ebx,1
    call a1dq_local
    test eax,eax
    jnz .no
    call a1dq_ready
    jmp .out
.no:
    mov eax,2
.out:
    pop rbx
    ret

a1dq_original:
    sub rsp,8
    call a1dq_if0
    test eax,eax
    jnz .no
    call nd_dell_owner_check_stopped_custody
    test eax,eax
    jnz .no
    call a1dq_local
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

; No imported call or clock follows these final local source checks.
a1dq_local:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    cmp [rel nd_dell_quiesce_state],ebx
    jne .no
    lea rdi,[rel a1dq_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .no
    mov al,[rel domain_capstone_nd]
    cmp al,[rel a1dq_class]
    jne .no
    mov al,[rel domain_capstone_active]
    cmp al,[rel a1dq_class+1]
    jne .no
    mov al,[rel domain_egress_bound]
    cmp al,[rel a1dq_class+2]
    jne .no
    jmp a1dq_transport
.no:
    mov eax,2
    ret

a1dq_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

; Only native fixed context/ring addresses may be dereferenced by stop.
a1dq_transport:
    mov rax,[rel guestnet_domain_ctx]
    test rax,rax
    jz .context
    lea rdx,[rel domain_ctx1]
    cmp rax,rdx
    jne .bad
.context:
    cmp byte [rel domain_capstone_nd],1
    ja .bad
    cmp byte [rel domain_capstone_active],1
    ja .bad
    cmp byte [rel domain_egress_bound],1
    ja .bad
    cmp byte [rel domain_capstone_active],0
    jne .nd
    cmp byte [rel domain_egress_bound],0
    je .rings
.nd:
    cmp byte [rel domain_capstone_nd],1
    jne .bad
.rings:
    mov rax,[rel domain_ctx1+virtio_domain_ctx.tx_ring]
    lea rdx,[rel domain_tx_ring1]
    cmp rax,rdx
    jne .bad
    mov rax,[rel domain_ctx1+virtio_domain_ctx.rx_ring]
    lea rdx,[rel domain_rx_ring1]
    cmp rax,rdx
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1dq_ready:
    mov rax,[rel guestnet_ring_epoch]
    cmp rax,[rel a1dq_epoch]
    jne .bad
    cmp qword [rel hv_guest_power_inflight],0
    jne .bad
    cmp qword [rel guestnet_domain_ctx],0
    jne .bad
    cmp word [rel guestnet_q_ready],0
    jne .bad
%macro A1DQ_BYTE_ZERO 1
    cmp byte [rel %1],0
    jne .bad
%endmacro
    A1DQ_BYTE_ZERO guestnet_driver_ok
    A1DQ_BYTE_ZERO guestnet_active
    A1DQ_BYTE_ZERO guestnet_net_up
    A1DQ_BYTE_ZERO guestnet_nat_up
    A1DQ_BYTE_ZERO guestnet_tx_retry_pending
    A1DQ_BYTE_ZERO guestnet_irq_pending
    A1DQ_BYTE_ZERO guestnet_irq_injected
    A1DQ_BYTE_ZERO guestnet_dhcp_inject_pending
    A1DQ_BYTE_ZERO guestnet_shell_probe_pending
    A1DQ_BYTE_ZERO guestnet_pending_cmd_ready
    cmp dword [rel guestnet_ingress_slot],0
    jne .bad
    cmp dword [rel guestnet_isr],0
    jne .bad
    cmp qword [rel guestnet_q_num],0
    jne .bad
%macro A1DQ_RING_ZERO 1
    cmp qword [rel %1],0
    jne .bad
    cmp qword [rel %1+8],0
    jne .bad
%endmacro
    A1DQ_RING_ZERO guestnet_q_desc
    A1DQ_RING_ZERO guestnet_q_avail
    A1DQ_RING_ZERO guestnet_q_used
    cmp dword [rel domain_ctx1+virtio_domain_ctx.lifecycle],DOMAIN_LIFE_STOPPED
    jne .bad
%macro A1DQ_PRIVATE_DRAINED 1
    mov rax,[rel %1+domain_ring.producer]
    cmp rax,[rel %1+domain_ring.consumer]
    jne .bad
    cmp dword [rel %1+domain_ring.count],0
    jne .bad
    cmp dword [rel %1+domain_ring.len],0
    jne .bad
%endmacro
    A1DQ_PRIVATE_DRAINED domain_tx_ring1
    A1DQ_PRIVATE_DRAINED domain_rx_ring1
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_hv_driver_domain_dell_quiesce_0 0
alignb 8
nd_dell_quiesce_state: resd 1
alignb 8
a1dq_epoch: resq 1
a1dq_class: resq 1
a1dq_binding: resb 2312
%endmacro
WDATA_BSS_DEFER WDATA_hv_driver_domain_dell_quiesce_0
