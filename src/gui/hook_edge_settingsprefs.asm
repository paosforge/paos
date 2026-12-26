;; MODULE gui/hook_edge_settingsprefs
;; LAYER 6
;; EXPORTS hook_settingsprefs_edge_declare, hook_settingsprefs_plan
;; IMPORTS svc/command_hook, gui/settings_prefs, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. SETTINGSPREFS is read-only;
; no selector or local login authority is exposed.
hook_settingsprefs_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_settingsprefs]
    lea  rax, [rel str_hstp_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hstp_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hstp_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_settingsprefs_plan]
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

; GET/OBSERVE settingsprefs. One cached read; selection is deliberately absent.
hook_settingsprefs_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call settings_prefs_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hstp_verb]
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
hook_edge_settingsprefs: times HE_SZ db 0
str_hstp_name: db "settingsprefs", 0
str_hstp_kind: db "desktop", 0
str_hstp_verb: db "SETTINGSPREFS", 0
str_hstp_schema: db "GET settingsprefs; OBSERVE settingsprefs [since=<u64>]. Cached live Settings window, page, pending action number and bounded zone/layout/language draft rows. UINT32_MAX means unavailable. No Show, Apply, Reset, selection, storage IO or pending identity/authority. Local HUMAN gates remain unchanged.", 0
