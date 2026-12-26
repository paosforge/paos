;; MODULE gui/hook_edge_installpane
;; LAYER 6
;; EXPORTS hook_installpane_edge_declare, hook_installpane_plan
;; IMPORTS svc/command_hook, gui/app_install_pane, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. INSTALLPANE is read-only;
; no selector or local login authority is exposed.
hook_installpane_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_installpane]
    lea  rax, [rel str_hinpr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hinpr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hinpr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_installpane_plan]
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

; GET/OBSERVE installpane. One cached read; selection is deliberately absent.
hook_installpane_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call app_install_pane_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hinpr_verb]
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
hook_edge_installpane: times HE_SZ db 0
str_hinpr_name: db "installpane", 0
str_hinpr_kind: db "desktop", 0
str_hinpr_verb: db "INSTALLPANE", 0
str_hinpr_schema: db "GET installpane; OBSERVE installpane [since=<u64>]. Cached initialized/phase/file_status/file_pending/shown/focused only. Phase0..2 AIN_IDLE..AIN_FINISHED; file_status0..3 AIN_FILE_IDLE..AIN_FILE_REFUSED;4294967295 unavailable. Exact visible captured chrome pane lifetime. No candidate/path/intent/private identity/choice/authority output, file IO, installation, grants, enrollment, approval/input, store or lifecycle effect. Original APPINSTALL remains local-owner gated.",0
