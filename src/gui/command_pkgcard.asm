;; MODULE gui/command_pkgcard
;; LAYER 6
;; EXPORTS pkgcard_declare, cmd_verb_pkgcard, pkgcard_request_kind
;; IMPORTS svc/command, gui/app_package_card, gui/widget, sec/session, sec/principal, core/lib/str
;; CAPS
;; OWNER saga:command
;; CONTEXT: bsp_only
; Typed read/paging of the current read-only disclosure. General chrome
; mutation stays forbidden. No open, Close, install or approval operation.
pkgcard_declare:
    lea rdi,[rel str_pkgcard_verb]
    lea rsi,[rel cmd_verb_pkgcard]
    xor edx,edx
    mov ecx,ARGT_TEXT
    xor r8,r8
    mov r9,1
    call command_register_verb
    ret

cmd_verb_pkgcard:
    call cmd_handler_prologue
    push rbx
    push r12
    push r13
    mov rbx,rdi
    mov r12,rsi
    mov byte [rel wgt_out_ready],0
    call wgt_out_reset
    mov qword [r12+RSP_VAL],0
    call session_shell_require_unlocked
    test eax,eax
    jnz .locked
    mov rdi,rbx
    call session_shell_request_principal
    cmp rax,PRIN_OWNER
    jne .owner
    mov rdi,[rbx+REQ_ARG]
    call pkgcard_request_kind
    cmp eax,2
    ja .bad
    mov r13d,eax
    test eax,eax
    jz .view
    mov edi,eax
    call app_package_card_page
    cmp eax,1
    jne .bad
.view:
    call app_package_card_view
    cmp eax,1
    jne .bad
    mov ebx,edx
    mov r13d,ecx
    push r8
    lea rdi,[rel str_pkgcard_ok]
    call wgt_out_str
    mov edi,ebx
    call wgt_out_dec
    lea rdi,[rel str_pkgcard_lines]
    call wgt_out_str
    mov edi,r13d
    call wgt_out_dec
    lea rdi,[rel str_pkgcard_pending]
    call wgt_out_str
    pop rdi
    call wgt_out_dec
    lea rdi,[rel str_pkgcard_tail]
    call wgt_out_str
    mov qword [r12+RSP_CODE],CMDE_OK
    jmp .reply
.locked:
    mov qword [r12+RSP_CODE],CMDE_DESKTOP_LOCKED
    jmp .refuse
.owner:
    mov qword [r12+RSP_CODE],CMDE_AUTHDENY
    jmp .refuse
.bad:
    mov qword [r12+RSP_CODE],CMDE_BADARG
.refuse:
    lea rdi,[rel str_pkgcard_refused]
    call wgt_out_str
.reply:
    mov byte [rel wgt_out_ready],1
    pop r13
    pop r12
    pop rbx
    ret

; Exact public grammar, shared with the HOOK planner. EAX0/1/2 or -1.
pkgcard_request_kind:
    push rbx
    mov rbx,rdi
    test rdi,rdi
    jz .bad
    lea rsi,[rel str_pkgcard_state]
    call strcmp
    test eax,eax
    jz .state
    mov rdi,rbx
    lea rsi,[rel str_pkgcard_previous]
    call strcmp
    test eax,eax
    jz .previous
    mov rdi,rbx
    lea rsi,[rel str_pkgcard_next]
    call strcmp
    test eax,eax
    jnz .bad
    mov eax,2
    jmp .out
.previous:
    mov eax,1
    jmp .out
.state:
    xor eax,eax
    jmp .out
.bad:
    mov eax,-1
.out:
    pop rbx
    ret

str_pkgcard_verb: db 'PKGCARD',0
str_pkgcard_state: db 'state',0
str_pkgcard_previous: db 'previous',0
str_pkgcard_next: db 'next',0
str_pkgcard_ok: db ' pkgcard=ok offset=',0
str_pkgcard_lines: db ' lines=',0
str_pkgcard_pending: db ' queued=',0
str_pkgcard_tail: db ' view=displayed effect=paging_only close=human approval=never',0
str_pkgcard_refused: db ' pkgcard=refused',0
