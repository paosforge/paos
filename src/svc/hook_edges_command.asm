;; MODULE svc/hook_edges_command
;; LAYER 5
;; EXPORTS hook_command_declare, hook_command_plan, hook_command_post
;; IMPORTS svc/command_hook, svc/command, svc/command_udp
;; OWNER saga:command
; One typed invocation over the LIVE registry, not a second verb list.
; INPUT command:<exact registered name> [native arguments]
; CATALOG/META remain the registry's argument/authority descriptions. Reads
; and mutations both use INPUT: neither GET nor OBSERVE can disguise an effect
; and evade HOOK's existing web-taint check. No principal, ticket, intent,
; nonce, physical confirmation or capability is manufactured here.

hook_command_declare:
    push rbx
    lea rbx,[rel hook_edge_command]
    lea  rax, [rel hcmd_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel hcmd_kind]
    mov  [rbx + HE_KIND], rax
    lea rax,[rel hcmd_schema]
    mov [rbx+HE_SCHEMA],rax
    lea rax,[rel hook_command_plan]
    mov [rbx+HE_PLAN],rax
    lea rax,[rel hook_command_post]
    mov [rbx+HE_POST],rax
    mov qword [rbx+HE_OBUF],0
    mov qword [rbx+HE_OREADY],0
    mov qword [rbx+HE_WITNESS],0
    mov rdi,rbx
    call command_hook_edge_register
    pop rbx
    ret

hook_command_plan:
    push rbx
    push r12
    push r13
    mov r12,rsi
    mov r13,rdx
    cmp edi,HOP_INPUT
    jne .na
    ; Resolve exactly as the console does. Return the submitted name even on
    ; a miss: the common HOOK lookup reports NOVERB and delegates nothing.
    mov rdi,r12
    call command_lookup
    cmp rax,-1
    je .name
    mov rbx,rax
    mov rdi,rax
    call command_verb_argt
    cmp eax,ARGT_TEXT
    je .copy
    cmp eax,ARGT_U64
    jne .none
    ; The typed u64 token covers the complete uint64 range, without prefix
    ; parsing or narrowing. Omitted arguments have the console's zero value.
    cmp byte [r13],0
    je .none
    mov rdi,r13
    call command_hook_parse_u64
    test edx,edx
    jz .bad
    jmp .copy
.none:
    cmp byte [r13],0
    jne .bad
.copy:
    mov rdi,r13
    call command_hook_arg_str
    ; Use the table's canonical name, with no cached list or fixed membership.
    mov rdi,rbx
    call command_verb_name
    mov r12,rax
.name:
    mov rax,r12
    xor edx,edx
    jmp .out
.na:
    xor eax,eax
    mov edx,HOOK_PLAN_NA
    jmp .out
.bad:
    xor eax,eax
    mov edx,HOOK_PLAN_BADARG
.out:
    pop r13
    pop r12
    pop rbx
    ret

hook_command_post:
    ; Refusals keep the common HOOK refusal projection and exact native RSP.
    ; On success, retain the existing native producer and select its ordinary
    ; reply formatter. This does not call a handler or decide authorization.
    cmp qword [rcx+RSP_CODE],CMDE_OK
    jne .none
    sub rsp,8
    ; The parsed instance lives in hook_line and is scrubbed before framing.
    ; Retain the registry's own immutable name, never that scratch pointer.
    mov rdi,rsi
    call command_lookup
    cmp rax,-1
    je .done
    mov rdi,rax
    call command_verb_name
    mov rdi,rax
    lea rsi,[rel command_hook_arg]
    call command_udp_hook_reply
.done:
    add rsp,8
.none:
    xor eax,eax
    ret

hcmd_name: db "command",0
hcmd_kind: db "service",0
hcmd_schema: db "input=command:<exact-live-verb> [native-arguments] types=registry-ARGT_NONE|ARGT_U64|ARGT_TEXT u64=whole-decimal-or-empty-zero discovery=CATALOG,META reply=canonical-native request<=4095,transport-and-native-bounds-unchanged authority=original-caller-and-native-dispatch;no-auto-confirm,no-auto-arm,no-owner-conversion",0

%macro WDATA_hook_command 0
align 8
hook_edge_command: times HE_SZ db 0
%endmacro
WDATA_DEFER WDATA_hook_command
