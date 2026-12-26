;; MODULE gui/hook_edge_appspane
;; LAYER 6
;; EXPORTS hook_appspane_edge_declare, hook_appspane_plan
;; IMPORTS svc/command_hook, gui/settings_apps, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. APPSPANE is read-only;
; no selector or local login authority is exposed.
hook_appspane_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_appspane]
    lea  rax, [rel str_hsapr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hsapr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hsapr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_appspane_plan]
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

; GET/OBSERVE appspane. One cached read; selection is deliberately absent.
hook_appspane_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call settings_apps_pane_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hsapr_verb]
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
hook_edge_appspane: times HE_SZ db 0
str_hsapr_name: db "appspane", 0
str_hsapr_kind: db "desktop", 0
str_hsapr_verb: db "APPSPANE", 0
str_hsapr_schema: db "GET appspane; OBSERVE appspane [since=<u64>]. Cached complete-form-scan flag, listing, row count and removal phase only. Unavailable counts/phases are4294967295. No current shown/initialized or installed-empty claim. No row contents, private choice, identity, medium, path, intent, grant, approval, input, refresh, policy, lifecycle or IO effect.",0
