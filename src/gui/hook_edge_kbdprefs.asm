;; MODULE gui/hook_edge_kbdprefs
;; LAYER 6
;; EXPORTS hook_kbdprefs_edge_declare, hook_kbdprefs_plan
;; IMPORTS svc/command_hook, gui/kbd_prefs, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. KBDPREFS is read-only;
; no selector or local login authority is exposed.
hook_kbdprefs_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_kbdprefs]
    lea  rax, [rel str_hkbp_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hkbp_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hkbp_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_kbdprefs_plan]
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

; GET/OBSERVE kbdprefs. One cached read; selection is deliberately absent.
hook_kbdprefs_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call kbd_prefs_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hkbp_verb]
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
hook_edge_kbdprefs: times HE_SZ db 0
str_hkbp_name: db "kbdprefs", 0
str_hkbp_kind: db "desktop", 0
str_hkbp_verb: db "KBDPREFS", 0
str_hkbp_schema: db "GET kbdprefs; OBSERVE kbdprefs [since=<u64>]. Cached public applied preference, active session layout, current/saved choice, validity, generation, legacy state and build selectability. No load, selection, storage IO or credentials. Session Alt+Shift does not change the saved preference.", 0
