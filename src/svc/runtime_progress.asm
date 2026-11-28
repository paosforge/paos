;; MODULE svc/runtime_progress
;; LAYER 5
;; EXPORTS runtime_progress_poll, runtime_progress_irq, runtime_progress_marker, runtime_progress_guest_cpu, runtime_progress_render, runtime_progress_snapshot
;; IMPORTS boot/serial, core/time, core/smp, core/sched, sec/principal, hv/vcpu_observe, hv/vcpu_ap, hv/vcpu_ap_run, hv/vmx, boot/boot_v2_health
;; CAPS
;; OWNER saga:svc
; Passive diagnostic only. No yield, stop, retire, quarantine, EFI or IPI.
; CPU rows are LAST IRQ samples. IF=0 gives stale/zero RIP, never a live claim.
; EFI stores inventory ID/operation/CPU/TSC only, never arguments or contents.
RP_BYTES equ 160
RP_CPUS equ 32
RP_HELD equ 8
runtime_progress_poll:
    call tsc_now
    mov [rel rp_heartbeat], rax
    call rp_cost_poll
    cmp byte [rel pbm_strong_health_published], 1
    jne .done ; ignore long boot preparation before the measured login leg
    cmp qword [rel rp_armed], 0
    jne .done
    mov qword [rel rp_armed], 1
    mov qword [rel rp_header+136], 1
    lea rax, [rel runtime_progress_marker]
    mov [rel serial_diagnostic_hook], rax
    lea rax, [rel runtime_progress_irq]
    mov [rel timer_diagnostic_hook], rax
.done:
    ret
; Ordinary host task entry only, never the VM-entry executor.
runtime_progress_guest_cpu:
    pushfq
    push rax
    call smp_current_logical
    mov [rel rp_guest_cpu], eax
    mov dword [rel rp_guest_cpu_valid], 1
    test eax,eax
    jnz .bound
    mov eax,[rel sched_cur]
    mov [rel rp_cost_domain],rax ; scheduler-owned slot, before first VM entry
.bound:
    pop rax
    popfq
    ret
; EDI CPU, RSI hardware interrupted RIP. Full IRQ context saved by caller.
runtime_progress_irq:
    cmp edi, RP_CPUS
    jae .done
    push rbx
    push r12
    push r13
    mov r12d, edi
    mov r13, rsi
    imul ebx, edi, RP_BYTES
    lea rax, [rel rp_rows]
    add rbx, rax
    call tsc_now
    mov [rbx], rax
    mov [rbx+8], r13
    lea rcx, [rel cpu_current_slot]
    mov edx, [rcx+r12*4]
    test r12d, r12d
    jnz .task
    mov edx, [rel sched_cur]
.task:
    mov [rbx+16], rdx
    inc qword [rbx+144]
    cmp qword [rel rp_armed], 0
    je .out
    cmp qword [rel rp_header], 0
    jne .emit
    mov rdx, rax
    sub rdx, [rel rp_heartbeat]
    jc .out
    mov rcx, [rel tsc_khz]
    test rcx, rcx
    jz .out
    imul rcx, 2000
    cmp rdx, rcx
    jbe .out
    mov r13, rax
    xor eax, eax
    mov edx, 1
    lock cmpxchg [rel rp_header], rdx ; single attempt; first outage only
    jnz .out
    mov rax, [rel rp_heartbeat]
    mov [rel rp_header+8], rax
    mov [rel rp_header+16], r13
    mov eax, [rel smp_discovered_count]
    cmp eax, RP_CPUS
    jbe .count
    mov eax, RP_CPUS
.count:
    mov [rel rp_header+24], rax
    movzx eax, byte [rel prin_login_stage]
    mov [rel rp_header+32], rax
    movzx eax, byte [rel prin_pw_fail_step]
    mov [rel rp_header+40], rax
    movzx eax, byte [rel prin_login_step]
    mov [rel rp_header+48], rax
    mov eax, [rel rp_guest_cpu_valid]
    mov [rel rp_header+56], rax
    mov eax, [rel rp_guest_cpu]
    mov [rel rp_header+64], rax
    mov rax, [rel vca_ready]
    mov [rel rp_header+72], rax
    mov eax, [rel vcg_ap]
    mov [rel rp_header+80], rax
    mov rax, [rel vob_records+136]
    mov [rel rp_header+88], rax
    mov rax, [rel vob_records+160]
    mov [rel rp_header+96], rax
    mov rax, [rel vob_records+32]
    mov [rel rp_header+104], rax
    mov [rel rp_header+112], r12
    mov rax, [rel rp_serial_dropped]
    mov [rel rp_header+128], rax
    call rp_cost_freeze
    mov ebx, 1
.freeze:
    mov edi, ebx
    lea rsi, [rel rp_frozen]
    imul eax, ebx, RP_BYTES
    lea rsi, [rsi+rax-RP_BYTES]
    call runtime_progress_snapshot
    inc ebx
    cmp ebx, RP_CPUS
    jbe .freeze
    mov qword [rel rp_header], 2 ; payload before publication, x86 TSO
.emit:
    cmp qword [rel rp_header], 2
    jne .out
    cmp r12, [rel rp_header+112]
    jne .out
    call serial_diagnostic_drain ; drain even after final page was queued
    mov eax, [rel rp_emit_page]
    cmp eax, RP_CPUS
    jbe .watch_page
    call rp_cost_emit
    jmp .out
.watch_page:
    mov edi, eax
    lea rsi, [rel rp_emit_copy]
    call runtime_progress_snapshot
    mov edi, [rel rp_emit_page]
    lea rsi, [rel rp_emit_copy]
    lea rdx, [rel rp_watch_line]
    call rp_watch_format
    lea rdi, [rel rp_watch_line]
    mov esi, eax
    call serial_telemetry_try ; no UART polling, one lock try
    test eax, eax
    jz .out
    inc dword [rel rp_emit_page]
.out:
    pop r13
    pop r12
    pop rbx
.done:
    ret
; EDI site/lock, ESI event: 1/2 Set,3/4 Get,5 wait,6 held,7 release.
; Gateway preserves integer arguments, status and flags. No secret reads.
runtime_progress_marker:
    cmp esi,8
    jae rp_cost_marker
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13d, esi
    call smp_current_logical
    cmp eax, RP_CPUS
    jae .out
    mov ebx, eax
    imul edi, eax, RP_BYTES
    lea rax, [rel rp_rows]
    add rdi, rax
    inc qword [rdi+136]
    inc qword [rdi+152]
    cmp r13d, 5
    jae .lock
    mov [rdi+24], r12
    mov [rdi+32], r13
    mov eax, r13d
    and eax, 1
    mov [rdi+40], rax
    push rdi
    call tsc_now
    pop rdi
    mov [rdi+48], rax
    inc qword [rdi+136]
    imul eax, ebx, 160
    lea rdx, [rel rp_efi_lines]
    add rdx, rax
    mov rdi, r12
    mov esi, r13d
    mov ecx, ebx
    call rp_efi_format
    mov rdi, rax
    call serial_diagnostic_tryline
    test eax, eax
    jnz .out
    lock inc qword [rel rp_serial_dropped]
    jmp .out
.lock:
    cmp r13d, 5
    jne .not_wait
    mov [rdi+56], r12
    jmp .finish
.not_wait:
    cmp r13d, 6
    jne .release
    mov qword [rdi+56], 0
    xor ecx, ecx
.find_empty:
    cmp [rdi+64+rcx*8], r12
    je .finish
    cmp qword [rdi+64+rcx*8], 0
    je .hold
    inc ecx
    cmp ecx, RP_HELD
    jb .find_empty
    inc qword [rdi+128]
    jmp .finish
.hold:
    mov [rdi+64+rcx*8], r12
    jmp .finish
.release:
    xor ecx, ecx
.find_lock:
    cmp [rdi+64+rcx*8], r12
    je .free
    inc ecx
    cmp ecx, RP_HELD
    jb .find_lock
    jmp .finish
.free:
    mov qword [rdi+64+rcx*8], 0
.finish:
    inc qword [rdi+136]
.out:
    pop r13
    pop r12
    pop rbx
    ret
; Page0 header,1..32 CPU0..31. RSI destination160B. Odd seq means unstable.
runtime_progress_snapshot:
    mov rdx, rsi
    cmp edi, RP_CPUS
    ja .bad
    lea rsi, [rel rp_header]
    test edi, edi
    jz .copy
    dec edi
    imul edi, RP_BYTES
    lea rsi, [rel rp_rows]
    cmp qword [rel rp_header], 2
    jne .row
    lea rsi, [rel rp_frozen]
.row:
    add rsi, rdi
.copy:
    mov r8, [rsi+136]
    mov r9, rsi
    mov rdi, rdx
    mov ecx, RP_BYTES/8
    cld
    rep movsq
    cmp r8, [r9+136]
    je .ok
    or qword [rdx+136], 1
.ok:
    mov eax, 1
    ret
.bad:
    xor eax, eax
    ret
; One next measurement, frozen ONLY by the existing first-outage watchdog.
; Current/previous poll pages: seq,entry,return,frames,class,RSA starts/ends,
; acquired,last entry,last exit,completed ticks,active entry,kind,
; domain residency at entry/return/freeze,VMX ticks at entry/return/freeze,slot.
; Residency uses CPU0 scheduler-selection boundaries and includes IRQ time.
; Odd seq means interrupted observation: never interpret it as an atomic row.
; No frame bytes, command text, addresses, crypto operands or verdict stored.
; RAX now; caller has made current seq odd. Single CPU0 writer.
rp_cost_account:
    mov rcx,[rel rp_cost_tick]
    test rcx,rcx
    jz .save
    cmp rax,rcx
    jb .save
    mov edx,[rel rp_cost_slot]
    cmp rdx,[rel rp_cost_domain]
    jne .save
    mov rdx,rax
    sub rdx,rcx
    add [rel rp_cost_total],rdx
.save:
    mov [rel rp_cost_tick],rax
    ret
; RAX exact original poll-entry TSC, ordinary BSP caller only.
rp_cost_poll:
    push rbx
    mov rbx,rax
    mov r8,[rel rp_cost_current]
    inc qword [rel rp_cost_current]
    mov rax,r8
    or rax,1
    mov [rel rp_cost_previous],rax
    lea rsi,[rel rp_cost_current+8]
    lea rdi,[rel rp_cost_previous+8]
    mov ecx,19
    cld
    rep movsq
    mov [rel rp_cost_previous],r8
    mov rax,rbx
    call rp_cost_account
    lea rdi,[rel rp_cost_current+8]
    xor eax,eax
    mov ecx,19
    rep stosq
    mov eax,[rel sched_cur]
    mov [rel rp_cost_slot],rax
    mov [rel rp_cost_current+8],rbx
    mov rax,[rel rp_cost_total]
    mov [rel rp_cost_current+104],rax
    mov rax,[rel hv_guestcpu_run_tsc_accum]
    mov [rel rp_cost_current+128],rax
    mov rax,[rel rp_cost_domain]
    mov [rel rp_cost_current+152],rax
    inc qword [rel rp_cost_current]
    pop rbx
    ret
; Existing ABI-preserving scalar marker gateway; CPU0 only.
rp_cost_marker:
    push r12
    push r13
    mov r12,rdi
    mov r13d,esi
    call smp_current_logical
    test eax,eax
    jnz .out
    cmp r13d,15
    ja .out
    call tsc_now
    mov r10,rax
    inc qword [rel rp_cost_current]
    call rp_cost_account
    cmp r13d,12
    je .switch
    ; No off-pump KAT/consumer may be counted as a received poll frame.
    cmp qword [rel rp_cost_current+8],0
    je .done
    cmp r13d,8
    je .rsa_start
    cmp r13d,9
    je .rsa_end
    cmp r13d,10
    je .frame
    cmp r13d,11
    je .class
    cmp r13d,13
    je .returned
    cmp r13d,15
    jne .done
    mov [rel rp_cost_current+56],r10
    jmp .done
.rsa_start:
    inc qword [rel rp_cost_current+40]
    mov [rel rp_cost_current+64],r10
    mov [rel rp_cost_current+88],r10
    mov [rel rp_cost_current+96],r12
    mov qword [rel rp_cost_current+56],0
    jmp .done
.rsa_end:
    inc qword [rel rp_cost_current+48]
    mov [rel rp_cost_current+72],r10
    mov rax,r10
    sub rax,[rel rp_cost_current+88]
    jc .done
    cmp qword [rel rp_cost_current+88],0
    je .done
    add [rel rp_cost_current+80],rax
    mov qword [rel rp_cost_current+88],0
    jmp .done
.frame:
    cmp qword [rel rp_cost_current+16],0
    jne .done
    inc qword [rel rp_cost_current+24]
    mov qword [rel rp_cost_current+32],0
    jmp .done
.class:
    cmp qword [rel rp_cost_current+16],0
    jne .done
    mov [rel rp_cost_current+32],r12
    jmp .done
.returned:
    mov [rel rp_cost_current+16],r10
    mov rax,[rel rp_cost_total]
    mov [rel rp_cost_current+112],rax
    mov rax,[rel hv_guestcpu_run_tsc_accum]
    mov [rel rp_cost_current+136],rax
    jmp .done
.switch:
    mov [rel rp_cost_slot],r12
.done:
    inc qword [rel rp_cost_current]
.out:
    pop r13
    pop r12
    ret
; Called at first outage while the native timer's full context is saved.
rp_cost_freeze:
    mov r8,[rel rp_cost_current]
    mov r9,[rel rp_cost_previous]
    lea rsi,[rel rp_cost_current]
    lea rdi,[rel rp_cost_frozen]
    mov ecx,40
    cld
    rep movsq
    call tsc_now
    mov rdx,[rel rp_cost_total]
    mov rcx,[rel rp_cost_slot]
    cmp rcx,[rel rp_cost_domain]
    jne .total
    sub rax,[rel rp_cost_tick]
    jc .total
    add rdx,rax
.total:
    mov [rel rp_cost_frozen+120],rdx
    mov rax,[rel hv_guestcpu_run_tsc_accum]
    mov [rel rp_cost_frozen+144],rax
    cmp r8,[rel rp_cost_current]
    je .previous
    or qword [rel rp_cost_frozen],1
.previous:
    cmp r9,[rel rp_cost_previous]
    je .done
    or qword [rel rp_cost_frozen+160],1
.done:
    ret
; Two extra immutable numeric pages AFTER the existing33 watch pages. One
; existing telemetry queue try per timer turn; no UART polling/retry loop.
rp_cost_emit:
    mov eax,[rel rp_cost_emit_page]
    cmp eax,2
    jae .out
    push rbx
    mov ebx,eax
    imul esi,eax,160
    lea rax,[rel rp_cost_frozen]
    add rsi,rax
    mov edi,ebx
    lea rdx,[rel rp_watch_line]
    call rp_watch_format
    ; Identical-length prefix preserves the existing bounded formatter.
    mov dword [rel rp_watch_line+17],0x74736f63 ; costs, not WATCH page identity
    mov byte [rel rp_watch_line+21],'s'
    lea rdi,[rel rp_watch_line]
    mov ecx,eax
    sub ecx,8 ; watch/costs word plus closing bracket and CRLF
    mov dword [rdi+rcx],0x74736f63
    mov byte [rdi+rcx+4],'s'
    lea rdi,[rel rp_watch_line]
    mov esi,eax
    call serial_telemetry_try
    test eax,eax
    jz .pop
    inc dword [rel rp_cost_emit_page]
.pop:
    pop rbx
.out:
    ret
; RAX scalar, RDI dest -> sixteen hex digits, RDI advanced.
rp_hex:
    mov ecx, 16
.digit:
    rol rax, 4
    mov edx, eax
    and edx, 15
    lea r8, [rel rp_digits]
    mov dl, [r8+rdx]
    mov [rdi], dl
    inc rdi
    loop .digit
    ret
; EDI site,ESI event,ECX CPU,RDX buffer -> RAX NUL-terminated line.
rp_efi_format:
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rdx
    mov r12d, edi
    mov r13d, esi
    mov r14d, ecx
    mov rdi, rbx
    lea rsi, [rel rp_efi_prefix]
    mov ecx, rp_efi_prefix_end-rp_efi_prefix
    rep movsb
    mov rax, r12
    call rp_hex
    mov byte [rdi], ' '
    inc rdi
    mov rax, r13
    call rp_hex
    mov byte [rdi], ' '
    inc rdi
    mov rax, r14
    call rp_hex
    lea rsi, [rel rp_efi_suffix]
    mov ecx, rp_efi_suffix_end-rp_efi_suffix
    rep movsb
    mov rax, rbx
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
; EDI page,RSI160B snapshot,RDX400B destination -> EAX line length.
rp_watch_format:
    push rbx
    push r12
    push r13
    mov rbx, rdx
    mov r12, rsi
    mov r13d, edi
    mov rdi, rdx
    lea rsi, [rel rp_watch_prefix]
    mov ecx, rp_watch_prefix_end-rp_watch_prefix
    rep movsb
    mov rax, r13
    call rp_hex
    mov byte [rdi], ' '
    inc rdi
    xor r13d, r13d
.word:
    mov rax, [r12+r13]
    call rp_hex
    add r13d, 8
    cmp r13d, RP_BYTES
    jb .word
    lea rsi, [rel rp_watch_suffix]
    mov ecx, rp_watch_suffix_end-rp_watch_suffix-1
    rep movsb
    mov eax, edi
    sub eax, ebx
    pop r13
    pop r12
    pop rbx
    ret
; Read-only existing GUESTVM diagnostic extension. EDI page0..32.
runtime_progress_render:
    push rbx
    sub rsp, RP_BYTES
    mov ebx, edi
    mov rsi, rsp
    call runtime_progress_snapshot
    call hv_out_reset
    lea rdi, [rel rp_reply]
    call hv_out_str
    mov eax, ebx
    call hv_out_dec
    lea rdi, [rel rp_reply_hex]
    call hv_out_str
    xor ebx, ebx
.word:
    mov rax, [rsp+rbx]
    call hv_linux_exit_hex
    add ebx, 8
    cmp ebx, RP_BYTES
    jb .word
    add rsp, RP_BYTES
    pop rbx
    ret
rp_digits: db '0123456789abcdef'
rp_efi_prefix: db '[PAOS64] runtime.efi site/event/cpu='
rp_efi_prefix_end:
rp_efi_suffix: db ' [runtime.efi]',13,10,0
rp_efi_suffix_end:
rp_watch_prefix: db '[PAOS64] runtime.watch page='
rp_watch_prefix_end:
rp_watch_suffix: db ' [runtime.watch]',13,10,0
rp_watch_suffix_end:
rp_reply: db ' GUESTVM EXITSTAT WATCH rev=1 page=',0
rp_reply_hex: db ' hex=',0
%include "core/abi/wdata.inc"
%macro WDATA_runtime_progress 0
align 8, db 0
rp_cost_current: times 160 db 0
rp_cost_previous: times 160 db 0
rp_cost_frozen: times 320 db 0
rp_cost_tick: dq 0
rp_cost_total: dq 0
rp_cost_domain: dq -1
rp_cost_slot: dq 0
rp_cost_emit_page: dd 0
align 8,db 0
rp_armed: dq 0
rp_heartbeat: dq 0
rp_guest_cpu: dd 0
rp_guest_cpu_valid: dd 0
rp_serial_dropped: dq 0
rp_header: times RP_BYTES db 0
rp_rows: times RP_BYTES*RP_CPUS db 0
rp_frozen: times RP_BYTES*RP_CPUS db 0
rp_emit_page: dd 0
rp_emit_copy: times RP_BYTES db 0
rp_watch_line: times 400 db 0
rp_efi_lines: times 160*RP_CPUS db 0
%endmacro
WDATA_DEFER WDATA_runtime_progress
