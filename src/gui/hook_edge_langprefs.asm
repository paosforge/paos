;; MODULE gui/hook_edge_langprefs
;; LAYER 6
;; EXPORTS hook_langprefs_edge_declare, hook_langprefs_plan
;; IMPORTS svc/command_hook, gui/lang_prefs, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. LANGPREFS is read-only;
; no selector or local login authority is exposed.
hook_langprefs_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_langprefs]
    lea  rax, [rel str_hlgp_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hlgp_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hlgp_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_langprefs_plan]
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

; GET/OBSERVE langprefs. One cached read; selection is deliberately absent.
hook_langprefs_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call lang_prefs_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hlgp_verb]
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
hook_edge_langprefs: times HE_SZ db 0
str_hlgp_name: db "langprefs", 0
str_hlgp_kind: db "desktop", 0
str_hlgp_verb: db "LANGPREFS", 0
str_hlgp_schema: db "GET langprefs; OBSERVE langprefs [since=<u64>]. Cached public selected ordinal, packed choice and saved tags, generation and legacy persistence state. No load, selection, storage IO or credential output. Language-catalog fallback is not the selected ordinal.", 0
