;; MODULE gui/hook_edges_pkgcard
;; LAYER 6
;; EXPORTS hook_pkgcard_edge_declare, hook_pkgcard_plan
;; IMPORTS svc/command_hook, gui/command_pkgcard, gui/widget
;; CAPS
;; OWNER saga:command
hook_pkgcard_edge_declare:
    push rbx
    lea rbx,[rel hook_edge_pkgcard]
    lea rax,[rel str_hpc_name]
    mov [rbx+HE_NAME],rax
    lea rax,[rel str_hpc_kind]
    mov [rbx+HE_KIND],rax
    lea rax,[rel str_hpc_schema]
    mov [rbx+HE_SCHEMA],rax
    lea rax,[rel hook_pkgcard_plan]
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

hook_pkgcard_plan:
    push r12
    mov r12,rdx
    cmp byte [rsi],0
    jne .bad
    cmp edi,HOP_GET
    je .get
    cmp edi,HOP_SET
    jne .na
    mov rdi,r12
    call pkgcard_request_kind
    sub eax,1
    cmp eax,1
    ja .bad
    call command_hook_arg_reset
    mov rdi,r12
    call command_hook_arg_str
    jmp .verb
.get:
    cmp byte [r12],0
    jne .bad
    call command_hook_arg_reset
    lea rdi,[rel str_hpc_state]
    call command_hook_arg_str
.verb:
    xor edx,edx
    lea rax,[rel str_hpc_verb]
    pop r12
    ret
.na:
    mov edx,HOOK_PLAN_NA
    xor eax,eax
    pop r12
    ret
.bad:
    mov edx,HOOK_PLAN_BADARG
    xor eax,eax
    pop r12
    ret

str_hpc_name: db 'package_disclosure',0
str_hpc_kind: db 'document',0
str_hpc_verb: db 'PKGCARD',0
str_hpc_state: db 'state',0
str_hpc_schema: db 'inst=singleton get=PKGCARD:state set=<previous|next>:PKGCARD input=na cancel=na view=displayed effect=queued_paging_only owner=required open=na close=human approval=never chrome_authority=unchanged',0
align 8
hook_edge_pkgcard: times (HE_SZ/8) dq 0
