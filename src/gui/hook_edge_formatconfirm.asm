;; MODULE gui/hook_edge_formatconfirm
;; LAYER 6
;; EXPORTS hook_formatconfirm_edge_declare, hook_formatconfirm_plan
;; IMPORTS svc/command_hook, gui/format_confirm, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. FORMATCONFIRM is read-only;
; no selector or local login authority is exposed.
hook_formatconfirm_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_formatconfirm]
    lea  rax, [rel str_hfc4r_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hfc4r_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hfc4r_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_formatconfirm_plan]
    mov  [rbx + HE_PLAN], rax
    mov  qword [rbx + HE_POST], 0
    lea  rax, [rel gui_out_buf]
    mov  [rbx + HE_OBUF], rax
    lea  rax, [rel gui_out_ready]
    mov  [rbx + HE_OREADY], rax
    mov  qword [rbx + HE_WITNESS], 0
    mov  rdi, rbx
    call command_hook_edge_register
    pop  rbx
    ret

; GET/OBSERVE formatconfirm. One cached read; selection is deliberately absent.
hook_formatconfirm_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call format_confirm_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hfc4r_verb]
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
hook_edge_formatconfirm: times HE_SZ db 0
str_hfc4r_name: db "formatconfirm", 0
str_hfc4r_kind: db "desktop", 0
str_hfc4r_verb: db "FORMATCONFIRM", 0
str_hfc4r_schema: db "GET formatconfirm; OBSERVE formatconfirm [since=<u64>]. Cached initialized/active/shown/focused booleans only. Original bounded title/chrome-owner/generation/visible window checks. No password/editor content, verification state, private binding, decision token, success, target snapshot, polling, request, decision, cancellation or event synthesis. Original local HUMAN and one-use effect gates unchanged.", 0
