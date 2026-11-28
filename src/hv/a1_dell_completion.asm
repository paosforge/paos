;; MODULE hv/a1_dell_completion
;; LAYER 5
;; EXPORTS a1_dell_completion_decode_virtual, a1_dell_completion_decode_virtual_full, a1_dell_completion_decode_data, a1_dell_completion_decode_data_heads, a1_dell_completion_apply
;; IMPORTS hv/vmx, hv/a1_dell_capture, hv/a1_i219_trap, hv/driver_domain_dell_owner, hv/a1_dell_bar
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired native CPU completion for ONE actual virtual-control or MAC data exit.
; decode_virtual() EAX1: actual capture consumed by the real virtual decoder,
; complete immutable result held privately. EAX2: terminal, capture closed.
; decode_data() uses the separate original physical-data decoder, same lifetime.
; apply(EDI=trusted native result dword) EAX1: CPU completed once,
; EAX2: terminal. Input value supplies NO authority; the future controller owes
; genuine facts and a successful virtual-model operation before calling apply.
; No physical MAC/MDIO/config, EPT grant, allocation, release or guest launch.
; Direct checked VMWRITE; CF/ZF failure never reports a resumable operation.
; Partial RSP VMCS effect before failed RIP write remains terminal/held.

a1_dell_completion_decode_virtual:
    push rbx
    sub rsp,16
    mov dword [rsp],1
    jmp a1cmp_decode

; No argument can supply BAR authority. The complete virtual decoder receives
; only the actual held native BAR base/extent frozen below and checked again
; after decoding and before every CPU effect. No physical-register dispatch.
a1_dell_completion_decode_virtual_full:
    push rbx
    sub rsp,16
    mov dword [rsp],2
    jmp a1cmp_decode

; Actual held BAR only, separate initial-head data classifier. All physical
; versus private routing and zero/pristine policy remain executor duties.
a1_dell_completion_decode_data_heads:
    push rbx
    sub rsp,16
    mov dword [rsp],3
    jmp a1cmp_decode

; Separate native data entry: same captured one-shot lifetime and CPU rules.
; A data candidate supplies no physical authority; the native controller owes
; per-register policy, current guards, actual checked HAL and readback first.
a1_dell_completion_decode_data:
    push rbx
    sub rsp,16
    mov dword [rsp],0
a1cmp_decode:
    cmp dword [rel a1cmp_phase],1
    je .bad
    mov dword [rel a1cmp_phase],0
    call a1_dell_capture_check
    test eax,eax
    jnz .bad
    lea rbx,[rel a1_dell_capture_record]
    cmp dword [rbx+8],1
    jne .bad
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1cmp_bar_base],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1cmp_bar_bytes],rax
    lea rdi,[rel nd_dell_owner_binding]
    mov esi,256
    mov rdx,rbx
    mov rcx,[rel a1cmp_bar_base]
    cmp dword [rsp],3
    je .data_heads
    cmp dword [rsp],2
    je .full_virtual
    cmp dword [rsp],1
    jne .data
    call a1_i219_trap_decode_virtual
    jmp .decoded
.full_virtual:
    mov r8,[rel a1cmp_bar_bytes]
    call a1_i219_trap_decode_virtual_full
    jmp .decoded
.data_heads:
    mov r8,[rel a1cmp_bar_bytes]
    call a1_i219_trap_decode_data_heads
    jmp .decoded
.data:
    call a1_i219_trap_decode
.decoded:
    cmp eax,1
    jne .bad
    call a1_dell_capture_check
    test eax,eax
    jnz .bad
    call a1cmp_bar_same
    test eax,eax
    jnz .bad
    lea rdi,[rel a1cmp_record]
    mov rsi,rbx
    mov ecx,384/8
    cld
    rep movsq
    mov dword [rel a1cmp_phase],1
    mov eax,1
    add rsp,16
    pop rbx
    ret
.bad:
    call a1cmp_terminal
    add rsp,16
    pop rbx
    ret

a1_dell_completion_apply:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov ebx,edi                     ; native result, zero extended dword
    cmp dword [rel a1cmp_phase],1
    jne .bad
    call a1_dell_capture_check       ; all original native sources still exact
    test eax,eax
    jnz .bad
    call a1cmp_bar_same
    test eax,eax
    jnz .bad
    lea rdi,[rel a1cmp_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    repe cmpsq                     ; decoded output is private, immutable too
    jne .bad
    lea rbp,[rel a1cmp_record]
    cmp dword [rbp+8],0             ; successful decoder consumed actual record
    jne .bad
    mov r14d,[rbp+268]
    cmp r14d,1
    je .direction
    cmp r14d,2
    jne .bad
.direction:
    mov r12d,[rbp+272]
    cmp r12d,15
    ja .bad
    mov eax,[rbp+276]
    cmp eax,2
    jb .bad
    cmp eax,8
    ja .bad
    mov r13,[rbp+64]
    add r13,rax
    jc .bad
    mov rdx,r13
    shl rdx,16
    sar rdx,16
    cmp rdx,r13
    jne .bad
    ; Consume before the first CPU effect. A failure may not retry any write.
    mov dword [rel a1cmp_phase],2
    cmp r14d,1
    jne .rip
    cmp r12d,4
    jne .rip
    mov edi,0x681c                 ; guest RSP comes from VMCS, not GPR[4]
    mov eax,ebx
    call a1cmp_write
    jc .bad
.rip:
    mov edi,0x681e
    mov rax,r13
    call a1cmp_write
    jc .bad
    cmp r14d,1
    jne .done
    cmp r12d,4
    je .done
    lea rdx,[rel a1cmp_gpr_order]
    movzx eax,byte [rdx+r12]
    lea rdx,[rel hv_linux_gpr]
    mov [rdx+rax*8],rbx             ; MOV r32 zero-extends full saved GPR
.done:
    call a1_dell_capture_close
    mov eax,1
    jmp .out
.bad:
    call a1cmp_terminal
.out:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

a1cmp_bar_same:
    mov rax,[rel a1_dell_bar_base]
    cmp rax,[rel a1cmp_bar_base]
    jne .no
    mov rax,[rel a1_dell_bar_bytes]
    cmp rax,[rel a1cmp_bar_bytes]
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1cmp_terminal:
    sub rsp,8
    mov dword [rel a1cmp_phase],3
    call a1_dell_capture_close
    mov eax,2
    add rsp,8
    ret

a1cmp_write:
    vmwrite rdi,rax
    jna .no
    clc
    ret
.no:
    stc
    ret

a1cmp_gpr_order:
    db 0,2,3,1,15,6,4,5,7,8,9,10,11,12,13,14

%include "core/abi/wdata.inc"
%macro WDATA_dell_completion 0
alignb 16
a1cmp_record: resb 384
a1cmp_bar_base: resq 1
a1cmp_bar_bytes: resq 1
a1cmp_phase: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_completion
