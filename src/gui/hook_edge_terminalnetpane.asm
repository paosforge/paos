;; MODULE gui/hook_edge_terminalnetpane
;; LAYER 6
;; EXPORTS hook_terminalnetpane_edge_declare, hook_terminalnetpane_plan
;; IMPORTS svc/command_hook, gui/settings_terminal_network, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. TERMINALNETPANE is read-only;
; no selector or local login authority is exposed.
hook_terminalnetpane_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_terminalnetpane]
    lea  rax, [rel str_hstnpr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hstnpr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hstnpr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_terminalnetpane_plan]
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

; GET/OBSERVE terminalnetpane. One cached read; selection is deliberately absent.
hook_terminalnetpane_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call settings_terminal_network_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hstnpr_verb]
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
hook_edge_terminalnetpane: times HE_SZ db 0
str_hstnpr_name: db "terminalnetpane", 0
str_hstnpr_kind: db "desktop", 0
str_hstnpr_verb: db "TERMINALNETPANE", 0
str_hstnpr_schema: db "GET terminalnetpane; OBSERVE terminalnetpane [since=<u64>]. Cached bind_pending/ready/save_pending/shown/focused booleans; original bounded current window and captured Save widget identity/birth/visibility checks. No draft, policy names, private custody tuple, phase, candidate, digest, consent, authority, file IO or input synthesis. Original local HUMAN Save remains native.",0
