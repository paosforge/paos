;; MODULE gui/hook_edge_chat
;; LAYER 6
;; EXPORTS hook_chat_edge_declare, hook_chat_plan
;; IMPORTS svc/command_hook, gui/chat_app
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. The existing CHAT_GETTEXT
; producer formats the rendered local chat turn. This edge adds no new verb,
; send, model evaluation, draft, external provider or confirmation authority.
hook_chat_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_chat]
    lea  rax, [rel str_hchat_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hchat_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hchat_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_chat_plan]
    mov  [rbx + HE_PLAN], rax
    mov  qword [rbx + HE_POST], 0
    lea  rax, [rel chat_out_buf]
    mov  [rbx + HE_OBUF], rax
    lea  rax, [rel chat_out_ready]
    mov  [rbx + HE_OREADY], rax
    mov  qword [rbx + HE_WITNESS], 0
    mov  rdi, rbx
    call command_hook_edge_register
    pop  rbx
    ret

; GET/OBSERVE chat. One original rendered-turn read; no selector or action.
hook_chat_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call hook_chat_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hchat_verb]
    xor  edx, edx
    jmp  .out
.bad:
    mov  edx, HOOK_PLAN_BADARG
    xor  eax, eax
    jmp  .out
.na:
    mov  edx, HOOK_PLAN_NA
    xor  eax, eax
.out:
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

align 8
hook_edge_chat: times HE_SZ db 0
str_hchat_name: db "chat", 0
str_hchat_kind: db "desktop", 0
str_hchat_verb: db "CHAT_GETTEXT", 0
str_hchat_schema: db "GET chat; OBSERVE chat [since=<u64>]. Read the original rendered local query, answer and mode through existing CHAT_GETTEXT and its caller authority. Original bounded640-byte reply. No Send, draft, model evaluation, VM, provider, physical approval, private chat confirmation identity, binding or intent. No window lifecycle effect.",0

hook_chat_reply_retire:
    mov byte [rel chat_out_ready],0
    mov byte [rel chat_out_buf],0
    jmp chat_out_reset
