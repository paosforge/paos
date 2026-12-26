;; MODULE hv/netmon_outage_owner
;; LAYER 5
;; EXPORTS nmo_owner_prepare, nmo_owner_set, nmo_owner_link, nmo_owner_poll, nmo_owner_observe, nmo_owner_finish, nmo_owner_byte, nmo_owner_projection, nmo_timer_tick, nmo_timer_fn
;; IMPORTS hv/driver_domain, hv/driver_domain_net, hv/vmx, dev/net/virtio_domain, net/netdev, net/carrier_drill, core/lib/fmt, boot/header
;; CAPS
;; OWNER saga:net
; Original handle/registry epoch and driver-domain START are distinct identities.
; No MMIO to an assigned PCI function; the guest's fixed helper owns its PHY.
nmo_timer_tick:
    mov rax,[rel nmo_timer_fn]
    test rax,rax
    jz .out
    jmp rax
.out: ret

nmo_owner_prepare:
    mov [rel nmo_owner_handle],rdi
    push rbx
    mov rbx,rdi
    call virtio_domain_is_handle
    test eax,eax
    jnz .guest
    mov qword [rel nmg_active],0
    mov rdi,rbx
    call netdev_carrier_drill_prepare
    mov [rel nmo_owner_epoch],rax
    pop rbx
    ret
.guest:
    mov rdi,rbx
    lea rsi,[rel virtio_domain_ops]
    call netdev_power_member
    test rax,rax
    jz .bad
    mov [rel nmg_epoch],rdx
    mov [rel nmg_handle],rbx
    call nd_ready_generation
    test eax,eax
    jz .bad
    mov [rel nmg_start],rax
    ; Fixed shell words only. Every variable comes from the current signed
    ; domain admission, never NETMON_STAT's caller-supplied text.
    lea rdi,[rel nmg_run]
    lea rsi,[rel nmg_run_head]
    call nmg_string
    mov rax,[rel nmg_start]
    call nmg_decimal
    mov byte [rdi],' '
    inc rdi
    lea rsi,[rel nd_nonce]
    call nmg_string
    lea rsi,[rel nmg_suffix]
    call nmg_string
    mov byte [rdi],0
    lea rdi,[rel nmg_restore]
    lea rsi,[rel nmg_restore_head]
    call nmg_string
    mov rax,[rel nmg_start]
    call nmg_decimal
    mov byte [rdi],' '
    inc rdi
    lea rsi,[rel nd_nonce]
    call nmg_string
    lea rsi,[rel nmg_suffix]
    call nmg_string
    mov byte [rdi],0
    ; Exact nonce/START prefix is matched only on real guest virtqueue TX.
    lea rdi,[rel nmg_prefix]
    lea rsi,[rel nmg_marker]
    call nmg_string
    lea rsi,[rel nd_nonce]
    call nmg_string
    mov byte [rdi],' '
    inc rdi
    mov rax,[rel nmg_start]
    call nmg_decimal
    mov byte [rdi],' '
    inc rdi
    mov byte [rdi],0
    mov qword [rel nmg_active],1
    mov qword [rel nmg_seen],0
    mov qword [rel nmg_ifindex],0
    mov qword [rel nmg_link],-1
    mov qword [rel nmg_sent],0
    mov rax,[rel nmg_epoch]
    mov [rel nmo_owner_epoch],rax
    pop rbx
    ret
.bad:
    mov qword [rel nmg_active],0
    mov rax,-1
    pop rbx
    ret

; Preserves the caller's desired operation (EDX). No selection/epoch redirect.
nmg_current:
    push rdx
    mov rdi,[rel nmg_handle]
    lea rsi,[rel virtio_domain_ops]
    call netdev_power_member
    test rax,rax
    jz .bad
    cmp rdx,[rel nmg_epoch]
    jne .bad
    call nd_ready_generation
    cmp rax,[rel nmg_start]
    jne .bad
    mov eax,1
    pop rdx
    ret
.bad:
    xor eax,eax
    pop rdx
    ret

nmo_owner_set:
    cmp qword [rel nmg_active],1
    je .guest
    jmp netdev_carrier_drill_set
.guest:
    call nmg_current
    test eax,eax
    jz .bad
    test edx,edx
    jz .restore
    cmp qword [rel nmg_sent],0
    jne .pending
    lea rdi,[rel nmg_run]
    call hv_vcon_rx_line
    test eax,eax
    jz .bad
    mov qword [rel nmg_sent],1
.pending:
    mov rax,-2                     ; delivered != executed/timer armed
    ret
.restore:
    call nmo_owner_link
    cmp rax,1
    jne .send
    cmp qword [rel nmg_restored],1
    jne .send
    xor eax,eax
    ret
.send:
    lea rdi,[rel nmg_restore]
    call hv_vcon_rx_line             ; independent native fallback, same tuple
.bad:
    mov rax,-1
    ret

nmo_owner_link:
    ; GUI/AP readers never perform BSP-only PHY MMIO or registry walks.
    mov al,1
    xchg al,[rel nmo_cache_busy]
    test al,al
    jnz .unknown
    call boot_ms_now
    sub rax,[rel nmo_cache+8]
    jc .stale
    cmp rax,2000
    ja .stale
    mov rax,[rel nmo_cache]
    mov byte [rel nmo_cache_busy],0
    ret
.stale:
    mov byte [rel nmo_cache_busy],0
.unknown:
    mov rax,-1
    ret

; BSP only. Publish one coherent physical observation; neither a GUI getter
; nor a lifecycle bit manufactures or refreshes this timestamp.
nmo_owner_poll:
    push rbx
    push r12
    cmp qword [rel nmg_active],1
    je .guest
    call netdev_carrier_drill_link
    mov r12,rax
    call boot_ms_now
    mov rbx,rax
    mov rdi,[rel nmo_owner_handle]
    mov rsi,[rel nmo_owner_epoch]
    lea rdx,[rel nmo_native_raw]
    call netdev_carrier_drill_observe
    call netdev_carrier_drill_outage
    mov [rel nmo_native_kind],rax
    mov al,1
    xchg al,[rel nmo_cache_busy]
    test al,al
    jnz .read
    mov [rel nmo_cache],r12
    mov [rel nmo_cache+8],rbx
    mov qword [rel nmo_cache+16],0
    mov rax,[rel nmo_native_raw]
    mov [rel nmo_cache+80],rax
    mov rax,[rel nmo_native_raw+40]
    mov [rel nmo_cache+88],rax
    mov rax,[rel nmo_native_kind]
    mov [rel nmo_cache+96],rax
    mov byte [rel nmo_cache_busy],0
    jmp .read
.guest:
    call nmg_current
    test eax,eax
    jz .read
    mov al,1
    xchg al,[rel nmg_busy]
    test al,al
    jnz .read
    mov al,1
    xchg al,[rel nmo_cache_busy]
    test al,al
    jnz .guest_unlock
    mov rax,[rel nmg_link]
    mov [rel nmo_cache],rax
    mov rax,[rel nmg_native_ms]
    mov [rel nmo_cache+8],rax
    mov qword [rel nmo_cache+16],1
    mov rax,[rel nmg_guest_ms]
    mov [rel nmo_cache+24],rax
    mov rax,[rel nmg_ifindex]
    mov [rel nmo_cache+32],rax
    mov rax,[rel nmg_admin]
    mov [rel nmo_cache+40],rax
    mov rax,[rel nmg_carrier]
    mov [rel nmo_cache+48],rax
    mov rax,[rel nmg_oper]
    mov [rel nmo_cache+56],rax
    mov rax,[rel nmg_restored]
    mov [rel nmo_cache+64],rax
    mov rax,[rel nmg_armed]
    mov [rel nmo_cache+72],rax
    mov qword [rel nmo_cache+80],0
    mov qword [rel nmo_cache+88],-1
    mov qword [rel nmo_cache+96],0
    mov byte [rel nmo_cache_busy],0
.guest_unlock:
    mov byte [rel nmg_busy],0
.read:
    call nmo_owner_link
    pop r12
    pop rbx
    ret

; RSI=destination for 13 qwords: link, native_ms, guest, guest_ms, ifindex,
; admin, carrier, oper, restored, armed, native_valid, raw_link, outage_kind.
; Nonblocking copy for actual GUI record.
; RAX=1 copied / 0 busy. No device operation or observation timestamp change.
nmo_owner_observe:
    mov al,1
    xchg al,[rel nmo_cache_busy]
    test al,al
    jnz .busy
    mov rdi,rsi
    lea rsi,[rel nmo_cache]
    mov ecx,13
    rep movsq
    mov byte [rel nmo_cache_busy],0
    mov eax,1
    ret
.busy:
    xor eax,eax
    ret

nmo_owner_finish:
    cmp qword [rel nmg_active],1
    je .guest
    call netdev_carrier_drill_finish
    test rax,rax
    jnz .out
    mov qword [rel nmo_owner_epoch],0
.out:
    ret
.guest:
    call nmo_owner_link
    cmp rax,1
    jne .bad
    cmp qword [rel nmg_restored],1
    jne .bad
    mov qword [rel nmo_owner_epoch],0
    mov qword [rel nmg_active],0
    xor eax,eax
    ret
.bad:
    mov rax,-1
    ret

; RDI=exact domain handle. EDX=1 only while episode projection owns this
; handle. RAX=observed operational link or -1 unknown; never lifecycle-up.
nmo_owner_projection:
    xor edx,edx
    cmp rdi,[rel nmo_owner_handle]
    jne .out
    cmp qword [rel nmo_owner_epoch],0
    je .out
    cmp qword [rel nmo_owner_epoch],-1
    je .out
    mov rsi,[rel nmo_owner_epoch]
    call nmo_owner_link
    mov edx,1
.out: ret

; AL real guest console byte. Preserve every register used by its original
; consumer. A truncated/foreign/replayed line cannot publish an observation.
nmo_owner_byte:
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    cmp qword [rel nmg_active],1
    jne .out
    cmp al,13
    je .out
    cmp al,10
    je .line
    mov ecx,[rel nmg_line_len]
    cmp ecx,192
    jae .overflow
    lea rdi,[rel nmg_line]
    mov [rdi+rcx],al
    inc dword [rel nmg_line_len]
    jmp .out
.overflow:
    mov dword [rel nmg_line_len],193
    jmp .out
.line:
    mov ecx,[rel nmg_line_len]
    mov dword [rel nmg_line_len],0
    cmp ecx,192
    jae .out
    lea rsi,[rel nmg_line]
    mov byte [rsi+rcx],0
    lea rdi,[rel nmg_prefix]
.prefix:
    mov al,[rdi]
    test al,al
    jz .fields
    cmp al,[rsi]
    jne .out
    inc rdi
    inc rsi
    jmp .prefix
.fields:
    lea rbx,[rel nmg_values]
    mov r10d,7
.next:
    call nmg_parse
    jc .out
    mov [rbx],rax
    add rbx,8
    dec r10d
    jz .end
    cmp byte [rsi],' '
    jne .out
    inc rsi
    jmp .next
.end:
    cmp byte [rsi],0
    jne .out
    call nmg_current
    test eax,eax
    jz .out
    lea rbx,[rel nmg_values]
    mov rax,[rbx]                    ; ifindex
    test rax,rax
    jz .out
    mov edx,0xffffffff
    cmp rax,rdx
    ja .out
    cmp qword [rel nmg_ifindex],0
    je .first
    cmp rax,[rel nmg_ifindex]
    jne .out
    mov rax,[rbx+8]
    cmp rax,[rel nmg_guest_ms]
    jbe .out
.first:
    cmp qword [rbx+16],1            ; admin 0/1
    ja .out
    cmp qword [rbx+24],2            ; raw carrier 0/1/unknown2
    ja .out
    cmp qword [rbx+32],2            ; operstate down/up/unknown2
    ja .out
    cmp qword [rbx+40],1            ; verified restore 0/1
    ja .out
    cmp qword [rbx+48],1            ; fixed helper timer armed 0/1
    ja .out
    mov rax,-1
    cmp qword [rbx+16],0
    jne .maybe_up
    cmp qword [rbx+32],0             ; actual admin AND operational down
    jne .publish
    xor eax,eax
    jmp .publish
.maybe_up:
    cmp qword [rbx+24],1
    jne .publish
    cmp qword [rbx+32],1
    jne .publish
    mov eax,1
.publish:
    ; Publish all fields under one nonblocking lock, including the timer's
    ; actual acknowledgement. Console delivery alone never arms the episode.
    mov r11,rax
    mov al,1
    xchg al,[rel nmg_busy]
    test al,al
    jnz .out
    mov rax,[rbx]
    mov [rel nmg_ifindex],rax
    mov rax,[rbx+8]
    mov [rel nmg_guest_ms],rax
    mov rax,[rbx+16]
    mov [rel nmg_admin],rax
    mov rax,[rbx+24]
    mov [rel nmg_carrier],rax
    mov rax,[rbx+32]
    mov [rel nmg_oper],rax
    mov rax,[rbx+40]
    mov [rel nmg_restored],rax
    mov rax,[rbx+48]
    mov [rel nmg_armed],rax
    mov [rel nmg_link],r11
    call boot_ms_now
    mov [rel nmg_native_ms],rax
    inc qword [rel nmg_seen]
    mov byte [rel nmg_busy],0
.out:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Private bounded formatters, input strings/decimal START are fixed admission.
nmg_string:
    lodsb
    test al,al
    jz .out
    stosb
    jmp nmg_string
.out: ret
nmg_decimal:
    xor ecx,ecx
    mov r8d,10
.loop:
    xor edx,edx
    div r8
    push rdx
    inc ecx
    test rax,rax
    jnz .loop
.digit:
    pop rax
    add al,'0'
    stosb
    loop .digit
    ret
nmg_parse:
    xor eax,eax
    xor ecx,ecx
.loop:
    movzx edx,byte [rsi]
    sub edx,'0'
    cmp edx,9
    ja .end
    inc ecx
    cmp ecx,15                     ; bounded uptime cannot overflow uint64
    ja .bad
    imul rax,10
    add rax,rdx
    inc rsi
    jmp .loop
.end:
    test ecx,ecx
    jz .bad
    clc
    ret
.bad: stc
    ret
nmg_run_head: db '/bin/busybox sh /sbin/paos-driver-outage run ',0
nmg_restore_head: db '/bin/busybox sh /sbin/paos-driver-outage restore ',0
nmg_suffix: db ' </dev/null >/dev/null 2>&1 &',0
nmg_marker: db 'PAOS_NMO1 ',0
%include "core/abi/wdata.inc"
%macro WDATA_hv_netmon_outage_owner 0
align 8
nmo_timer_fn: dq 0
nmo_owner_handle: dq 0
nmo_owner_epoch: dq 0
nmg_active: dq 0
nmg_handle: dq 0
nmg_epoch: dq 0
nmg_start: dq 0
nmg_sent: dq 0
nmg_seen: dq 0
nmg_ifindex: dq 0
nmg_native_ms: dq 0
nmg_guest_ms: dq 0
nmg_link: dq -1
nmg_admin: dq 2
nmg_carrier: dq 2
nmg_oper: dq 2
nmg_restored: dq 0
nmg_armed: dq 0
nmg_busy: db 0
nmo_cache_busy: db 0
align 8
nmo_cache: dq -1,0,0,0,0,2,2,2,0,0,0,-1,0
nmo_native_raw: times 8 dq 0
nmo_native_kind: dq 0
nmg_line_len: dd 0
nmg_line: times 194 db 0
nmg_values: times 7 dq 0
nmg_prefix: times 64 db 0
nmg_run: times 160 db 0
nmg_restore: times 160 db 0
%endmacro
WDATA_DEFER WDATA_hv_netmon_outage_owner
