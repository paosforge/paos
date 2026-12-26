;; MODULE gui/command_approval
;; LAYER 6
;; EXPORTS approval_declare, hook_approval_declare, cmd_verb_approvalstate, hook_approval_plan
;; IMPORTS svc/command, svc/command_hook, gui/app_confirm, gui/widget, sec/session, sec/principal
;; CAPS
;; OWNER saga:command
;; CONTEXT: bsp_only
; Owner-only public read of the frozen proposal already on screen. No SET,
; INPUT, cancellation, policy change or human confirmation is offered.
approval_declare:
    lea rdi,[rel str_approval_verb]
    lea rsi,[rel cmd_verb_approvalstate]
    xor edx,edx
    mov ecx,ARGT_NONE
    xor r8,r8
    mov r9,1
    call command_register_verb
    ret

cmd_verb_approvalstate:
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
    mov rax,[rbx+REQ_ARG]
    test rax,rax
    jz .read
    cmp byte [rax],0
    jne .bad
.read:
    xor edi,edi
    call app_confirm_line
    test rax,rax
    jz .absent
    mov r13,rax
    lea rdi,[rel str_approval_visible]
    call wgt_out_str
    mov rdi,r13
    call wgt_out_str
    mov r13d,1
.loop:
    mov edi,r13d
    call app_confirm_line
    test rax,rax
    jz .bad
    mov rbx,rax
    lea rdi,[rel str_approval_sep]
    call wgt_out_str
    mov rdi,rbx
    call wgt_out_str
    inc r13d
    cmp r13d,18
    jb .loop
    jmp .ok
.absent:
    lea rdi,[rel str_approval_absent]
    call wgt_out_str
.ok:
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
    ; Never return a partial proposal when a read could not finish.
    call wgt_out_reset
    lea rdi,[rel str_approval_refused]
    call wgt_out_str
.reply:
    mov byte [rel wgt_out_ready],1
    pop r13
    pop r12
    pop rbx
    ret

hook_approval_declare:
    push rbx
    lea rbx,[rel hook_edge_approval]
    lea rax,[rel str_approval_edge]
    mov [rbx+HE_NAME],rax
    lea rax,[rel str_approval_kind]
    mov [rbx+HE_KIND],rax
    lea rax,[rel str_approval_schema]
    mov [rbx+HE_SCHEMA],rax
    lea rax,[rel hook_approval_plan]
    mov [rbx+HE_PLAN],rax
    mov qword [rbx+HE_POST],0
    lea rax,[rel wgt_out_buf]
    mov [rbx+HE_OBUF],rax
    lea rax,[rel wgt_out_ready]
    mov [rbx+HE_OREADY],rax
    mov qword [rbx+HE_WITNESS],0
    mov rdi,rbx
    call command_hook_edge_register
    pop rbx
    ret

hook_approval_plan:
    cmp byte [rsi],0
    jne .bad
    cmp edi,HOP_GET
    jne .na
    cmp byte [rdx],0
    jne .bad
    call command_hook_arg_reset
    xor edx,edx
    lea rax,[rel str_approval_verb]
    ret
.na:
    mov edx,HOOK_PLAN_NA
    xor eax,eax
    ret
.bad:
    mov edx,HOOK_PLAN_BADARG
    xor eax,eax
    ret

str_approval_verb: db 'APPROVALSTATE',0
str_approval_edge: db 'app_approval',0
str_approval_kind: db 'dialog',0
str_approval_schema: db 'inst=singleton get=APPROVALSTATE set=na input=na cancel=na owner=required view=current_visible_frozen_proposal approval=human_keyboard_only authority=unchanged',0
str_approval_visible: db ' approval=human_keyboard_only proposal=visible lines=18 | ',0
str_approval_absent: db ' approval=human_keyboard_only proposal=absent',0
str_approval_refused: db ' approval=refused',0
str_approval_sep: db ' | ',0
align 8
hook_edge_approval: times (HE_SZ/8) dq 0
