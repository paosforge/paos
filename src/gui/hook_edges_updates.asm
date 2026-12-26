;; MODULE gui/hook_edges_updates
;; LAYER 6
;; EXPORTS hook_updates_edge_declare, hook_updates_plan, hook_updates_post
;; IMPORTS svc/command, svc/command_hook, svc/command_auth, gui/settings_update_observation
;; CAPS
;; OWNER saga:command
; A passive UNO1 read through the existing UPDATEOBS registry entry. No local
; gesture, request, backend tick, automatic preference or update authority.
; GET takes the native fresh 32-lowercase-hex nonce. OBSERVE witnesses the whole
; snapshot, including its sampling time; it is not a stable progress counter.
hook_updates_edge_declare:
    push rbx
    lea rbx,[rel hook_edge_updates]
    lea rax,[rel str_hup_name]
    mov [rbx+HE_NAME],rax
    lea rax,[rel str_hup_kind]
    mov [rbx+HE_KIND],rax
    lea rax,[rel str_hup_schema]
    mov [rbx+HE_SCHEMA],rax
    lea rax,[rel hook_updates_plan]
    mov [rbx+HE_PLAN],rax
    lea rax,[rel hook_updates_post]
    mov [rbx+HE_POST],rax
    lea rax,[rel command_auth_out_buf]
    mov [rbx+HE_OBUF],rax
    lea rax,[rel command_auth_out_ready]
    mov [rbx+HE_OREADY],rax
    mov qword [rbx+HE_WITNESS],0
    mov rdi,rbx
    call command_hook_edge_register
    pop rbx
    ret

hook_updates_plan:
    cmp edi,HOP_GET
    jne .na
    cmp byte [rsi],0
    jne .bad
    xor ecx,ecx
.nonce:
    mov al,[rdx+rcx]
    cmp al,'0'
    jb .bad
    cmp al,'9'
    jbe .next
    cmp al,'a'
    jb .bad
    cmp al,'f'
    ja .bad
.next:
    inc ecx
    cmp ecx,32
    jb .nonce
    cmp byte [rdx+32],0
    jne .bad
    push rdx
    call command_hook_arg_reset
    pop rdi
    call command_hook_arg_str
    mov byte [rel command_auth_out_ready],0
    mov byte [rel command_auth_out_buf],0
    lea rax,[rel str_hup_verb]
    ret
.na:
    mov edx,HOOK_PLAN_NA
    xor eax,eax
    ret
.bad:
    mov edx,HOOK_PLAN_BADARG
    xor eax,eax
    ret

; Only copy a fresh complete native record after the original gate accepted.
; Validate the fixed wire shape, echoed request nonce and every hex byte. The
; native UNO1 getter owns the snapshot semantics; no provider is called here.
hook_updates_post:
    push rbx
    push r12
    mov rbx,rcx
    mov r12,rdx
    cmp qword [rbx+RSP_CODE],CMDE_OK
    jne .refused
    cmp byte [rel command_auth_out_ready],1
    jne .bad
    lea rdi,[rel command_auth_out_buf]
    lea rsi,[rel str_hup_head]
    xor ecx,ecx
.head:
    mov al,[rsi+rcx]
    cmp al,[rdi+rcx]
    jne .bad
    inc ecx
    cmp ecx,12
    jb .head
    xor ecx,ecx
.nonce:
    mov al,[r12+rcx]
    cmp al,[rdi+rcx+12]
    jne .bad
    inc ecx
    cmp ecx,32
    jb .nonce
    cmp byte [r12+32],0
    jne .bad
    cmp word [rdi+44],' b'
    jne .bad
    cmp byte [rdi+46],'='
    jne .bad
    cmp word [rdi+111],' s'
    jne .bad
    cmp byte [rdi+113],'='
    jne .bad
    cmp word [rdi+122],' d'
    jne .bad
    cmp byte [rdi+124],'='
    jne .bad
    mov ecx,47
.hex:
    mov al,[rdi+rcx]
    cmp al,'0'
    jb .bad
    cmp al,'9'
    jbe .next
    cmp al,'a'
    jb .bad
    cmp al,'f'
    ja .bad
.next:
    inc ecx
    cmp ecx,111
    jne .boot_end
    mov ecx,114
.boot_end:
    cmp ecx,122
    jne .data_end
    mov ecx,125
.data_end:
    cmp ecx,1277
    jb .hex
    cmp byte [rdi+1277],0
    jne .bad
    call command_hook_out_reset
    lea rdi,[rel command_auth_out_buf]
    mov esi,1277
    call command_hook_out_strn
    mov byte [rel command_auth_out_ready],0
    mov byte [rel command_auth_out_buf],0
    mov eax,1
    jmp .out
.bad:
    mov qword [rbx+RSP_CODE],CMDE_BADARG
    mov qword [rbx+RSP_VAL],0
    mov byte [rel command_auth_out_ready],0
    mov byte [rel command_auth_out_buf],0
    call command_hook_out_reset
    lea rdi,[rel str_hup_bad]
    call command_hook_out_str
    mov eax,1
    jmp .out
.refused:
    xor eax,eax
.out:
    pop r12
    pop rbx
    ret

str_hup_name: db 'updates',0
str_hup_kind: db 'service',0
str_hup_verb: db 'UPDATEOBS',0
str_hup_head: db 'UPDATEOBS n='
str_hup_bad: db ' hook err=updates_reply_incomplete',0
str_hup_schema: db 'v=1 inst=singleton get=<nonce:32lowerhex>:UPDATEOBS reply=1277ASCII:UNO1-public576B observe=whole-snapshot-including-sampled-time native_authority=unchanged read=passive list=na set=na input=na cancel=na check=local-human download=local-human restart=local-human automatic=local-human no-complete-workflow-claim',0
align 8
hook_edge_updates: times HE_SZ db 0
