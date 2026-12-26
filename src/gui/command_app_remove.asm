;; MODULE gui/command_app_remove
;; LAYER 6
;; PURPOSE Owner-bound passive scalar view of the native removal coordinator.
;; EXPORTS app_remove_command_declare
;; IMPORTS gui/app_remove, sec/session, svc/command, svc/command_udp, core/smp, core/lib/fmt, core/lib/str
;; OWNER saga:app_store
;; CONTEXT: bsp_only
; Only four bounded public coordination facts leave this view. No row,
; operation ticket, seal token, grant or instance is exported. Reads cannot
; begin/poll/tick removal, consume physical confirmation or reach a writer.

app_remove_command_declare:
    lea rdi,[rel aro_verb]
    lea rsi,[rel cmd_verb_appremovestate]
    xor edx,edx
    mov ecx,ARGT_TEXT
    xor r8d,r8d
    xor r9d,r9d
    jmp command_register_verb

cmd_verb_appremovestate:
    call cmd_handler_prologue
    push rbx
    push r12
    mov rbx,rsi
    mov r12,rdi
    call aro_retire
    mov qword [rbx+RSP_CODE],CMDE_AUTHDENY
    mov qword [rbx+RSP_VAL],0
    mov qword [rbx+RSP_HINT],0
    call smp_current_logical
    test eax,eax
    jnz .out
    cmp byte [rel cmd_in_dispatch],1
    jne .out
    cmp qword [r12+REQ_PRINCIPAL],CMD_PRINCIPAL_OWNER
    jne .out
    call session_shell_require_unlocked
    test eax,eax
    jnz .out
    cmp qword [rel session_bound_pid],CMD_PRINCIPAL_OWNER
    jne .out
    mov rax,[rel session_authority_epoch]
    test rax,rax
    jz .out
    cmp rax,-1
    je .out
    cmp rax,[rel session_authority]
    jne .out
    mov [rel aro_epoch],rax
    mov qword [rbx+RSP_CODE],CMDE_BADARG
    mov rdi,[r12+REQ_ARG]
    call aro_argument
    test eax,eax
    jz .retire
    mov rsi,rdi
    lea rdi,[rel aro_nonce]
    mov ecx,32
    cld
    rep movsb
    call app_remove_public_state
    cmp rax,-1
    je .retire
    mov rdx,rax
    and eax,7
    mov [rel aro_status_value],rax
    mov rax,rdx
    shr rax,3
    and eax,7
    mov [rel aro_phase],rax
    mov rax,rdx
    shr rax,6
    and eax,1
    mov [rel aro_writer_busy],rax
    shr rdx,7
    mov [rel aro_store_busy],rdx
    ; Native BSP command dispatch cannot interleave lifecycle idle work. Bind
    ; the projection again to the original unlocked owner before publication.
    call session_shell_require_unlocked
    test eax,eax
    jnz .retire
    cmp qword [rel session_bound_pid],CMD_PRINCIPAL_OWNER
    jne .retire
    mov rax,[rel aro_epoch]
    cmp rax,[rel session_authority_epoch]
    jne .retire
    cmp rax,[rel session_authority]
    jne .retire
    call aro_format
    mov byte [rel aro_ready],1
    mov qword [rbx+RSP_CODE],CMDE_OK
    mov rax,[rel aro_store_busy]
    mov [rbx+RSP_VAL],rax
    lea rax,[rel aro_output]
    mov [rbx+RSP_HINT],rax
    jmp .out
.retire:
    call aro_retire
.out:
    pop r12
    pop rbx
    ret

