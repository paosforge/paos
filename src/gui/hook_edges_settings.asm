;; MODULE gui/hook_edges_settings
;; LAYER 6
;; EXPORTS hook_settings_edge_declare, hook_settings_plan
;; IMPORTS svc/command_hook, gui/command_prefcancel, gui/command_prefpage, gui/command_prefview, gui/widget
;; CAPS
;; OWNER saga:command
; The singleton names the current Settings preview, never a future app or a
; remembered widget slot. The ordinary native handler rescans its live form.
hook_settings_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_settings]
    lea  rax, [rel str_hsc_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hsc_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hsc_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_settings_plan]
    mov  [rbx + HE_PLAN], rax
    mov  qword [rbx + HE_POST], 0
    lea  rax, [rel wgt_out_buf]
    mov  [rbx + HE_OBUF], rax
    lea  rax, [rel wgt_out_ready]
    mov  [rbx + HE_OREADY], rax
    mov  qword [rbx + HE_WITNESS], 0
    mov  rdi, rbx
    call command_hook_edge_register
    pop  rbx
    ret

hook_settings_plan:
    push r12
    mov  r12, rdx
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    cmp  edi, HOP_GET
    je   .get
    cmp  edi, HOP_CANCEL
    je   .cancel
    cmp  edi, HOP_SET
    jne  .na
    cmp  byte [rsi], 0
    jne  .bad
    mov  rdi, r12
    call prefpage_index
    test edx, edx
    jz   .bad
    call command_hook_arg_reset
    mov  rdi, r12
    call command_hook_arg_str
    lea  rax, [rel str_hsc_page_verb]
    jmp  .out
.get:
    cmp  byte [rsi], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hsc_view_verb]
    jmp  .out
.cancel:
    cmp  byte [rsi], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hsc_verb]
    jmp  .out
.na:
    mov  edx, HOOK_PLAN_NA
    xor  eax, eax
    jmp  .out
.bad:
    mov  edx, HOOK_PLAN_BADARG
    xor  eax, eax
.out:
    pop  r12
    ret

str_hsc_name: db "settings", 0
str_hsc_kind: db "service", 0
str_hsc_verb: db "PREFCANCEL", 0
str_hsc_view_verb: db "PREFVIEW", 0
str_hsc_page_verb: db "PREFPAGE", 0
str_hsc_schema: db "inst=singleton cancel=PREFCANCEL get=PREFVIEW set=<page:0..11>:PREFPAGE list=na input=na scope=current_live_time_language_preview saved=unchanged focus=native_sidebar_rule human_confirmation=never apply=na reset=na native_authority=unchanged", 0
align 8
hook_edge_settings: times (HE_SZ / 8) dq 0
