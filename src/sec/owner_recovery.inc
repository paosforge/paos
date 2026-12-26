; Public owner documentation through AUTHSTAT's existing read-only row.
; The direct historical setters are not called unless their entire bodies
; are exactly mov eax,-2;ret. No credential, enrollment, NVRAM or owner-store
; access occurs. An unfamiliar implementation is UNOBSERVED, never invoked.
; This is a 0.1 documentation witness; it implements no reset service.
principal_recovery_document_stage:
    push rbx
    call prin_recovery_reset_probe
    mov ebx, eax
    call command_auth_out_reset
    lea rdi, [rel prin_recovery_header]
    call command_auth_put_str
    lea rdi, [rel prin_recovery_unknown]
    test ebx, ebx
    jz .policy
    lea rdi, [rel prin_recovery_refused]
.policy:
    call command_auth_put_str
    lea rdi, [rel prin_recovery_document]
    call command_auth_put_str
    mov byte [rel command_auth_out_ready], 1
    pop rbx
    ret

prin_recovery_reset_probe:
    push rbx
    lea rdi, [rel principal_enroll_password]
    call prin_recovery_refusal_probe
    test eax, eax
    jz .out
    lea rdi, [rel principal_reset_password]
    call prin_recovery_refusal_probe
    test eax, eax
    jz .out
    lea rdi, [rel principal_enroll_common]
    call prin_recovery_refusal_probe
.out:
    pop rbx
    ret

prin_recovery_refusal_probe:
    xor eax, eax
    cmp dword [rdi], 0xfffffeb8       ; B8 FE FF FF FF C3, whole unchanged body
    jne .out
    cmp word [rdi + 4], 0xc3ff
    jne .out
    mov rax, rdi
    xor edi, edi
    xor esi, esi
    sub rsp, 8
    call rax                        ; only the exact unconditional refusal
    add rsp, 8
    cmp eax, -2
    sete al
    movzx eax, al
.out:
    ret

prin_recovery_header: db "AUTHSTAT recovery_schema=owner-recovery-0.1-v1 direct_setters=",0
prin_recovery_refused: db "refused",10,0
prin_recovery_unknown: db "unobserved",10,0
prin_recovery_document: incbin "docs/OWNER_RECOVERY_01.txt"
    db 0
