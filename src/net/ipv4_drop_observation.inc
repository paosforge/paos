; Passive, bounded record of the LAST IPv4 frame the shared demux discarded for a
; wrong header checksum (command_udp.asm udp_handle_ipv4), never an admission mode.
; The discard itself is unchanged: this runs after the decision, on the drop path
; only, and nothing in the product reads it back except the census writer.
; total: every discard is counted (lock prefix), recorded or not.
; A busy witness, a NULL frame or a span outside 14..80 bytes skips the record only.
; Record (112 bytes): u64 never-reused seq, u64 total at record, u64 frame length,
; u64 boot-ms at record, 80 frame bytes (Ethernet header first).
ipv4_drop_observe:
    ; RDI=original caller-owned frame, RSI=its length. Clobbers caller-saved only.
    lock inc qword [rel ipv4_drop_observation_total]
    test rdi, rdi
    jz .done
    cmp rsi, 14
    jb .done
    cmp rsi, 80
    ja .done
    mov al, 1
    xchg al, byte [rel ipv4_drop_observation_lock]
    test al, al
    jnz .done
    push rbx
    push r12
    push r13
    mov r12, rdi
    mov r13, rsi
    lea rbx, [rel ipv4_drop_observation_state]
    mov rdi, rbx
    xor esi, esi
    mov edx, 112
    call memset
    inc qword [rel ipv4_drop_observation_generation]
    mov rax, [rel ipv4_drop_observation_generation]
    mov [rbx], rax
    mov rax, [rel ipv4_drop_observation_total]
    mov [rbx+8], rax
    mov [rbx+16], r13
    call boot_ms_now
    mov [rbx+24], rax
    lea rdi, [rbx+32]
    mov rsi, r12
    mov rdx, r13
    call memcpy
    mov byte [rel ipv4_drop_observation_lock], 0
    pop r13
    pop r12
    pop rbx
.done:
    ret

ipv4_drop_observation_snapshot:
    ; RDI=112-byte destination. RAX=0 busy/absent, else the record's seq.
    ; RDX=the always-counted total at this read. Copy only; no frame or demux call.
    mov al, 1
    xchg al, byte [rel ipv4_drop_observation_lock]
    test al, al
    jnz .busy
    push rbx
    mov rbx, [rel ipv4_drop_observation_state]
    test rbx, rbx
    jz .release
    lea rsi, [rel ipv4_drop_observation_state]
    mov edx, 112
    call memcpy
.release:
    mov byte [rel ipv4_drop_observation_lock], 0
    mov rax, rbx
    mov rdx, [rel ipv4_drop_observation_total]
    pop rbx
    ret
.busy:
    xor eax, eax
    mov rdx, [rel ipv4_drop_observation_total]
    ret

%include "core/abi/wdata.inc"
%macro WDATA_ipv4_drop_observation 0
alignb 8
ipv4_drop_observation_generation: resq 1
ipv4_drop_observation_total: resq 1
ipv4_drop_observation_lock: resb 1
alignb 8
ipv4_drop_observation_state: resb 112
%endmacro
