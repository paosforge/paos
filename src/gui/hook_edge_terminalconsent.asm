;; MODULE gui/hook_edge_terminalconsent
;; LAYER 6
;; EXPORTS hook_terminalconsent_edge_declare, hook_terminalconsent_plan
;; IMPORTS svc/command_hook, gui/terminal_consent, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. TERMINALCONSENT is read-only;
; no selector or local login authority is exposed.
hook_terminalconsent_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_terminalconsent]
    lea  rax, [rel str_htcr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_htcr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_htcr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_terminalconsent_plan]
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

; GET/OBSERVE terminalconsent. One cached read; selection is deliberately absent.
hook_terminalconsent_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call terminal_consent_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_htcr_verb]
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
hook_edge_terminalconsent: times HE_SZ db 0
str_htcr_name: db "terminalconsent", 0
str_htcr_kind: db "desktop", 0
str_htcr_verb: db "TERMINALCONSENT", 0
str_htcr_schema: db "GET terminalconsent; OBSERVE terminalconsent [since=<u64>]. Cached initialized/pending/shown/focused booleans; shown requires original title/chrome-owner/generation/window checks. No request id, snapshot arguments, app hash, key, token, epoch, arming/answer, grant polling, approval, denial, cancellation or event synthesis. Original local HUMAN consent and effect gates unchanged.", 0
