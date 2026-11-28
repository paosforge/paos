;; MODULE gui/hook_edges_textview
;; LAYER 6
;; EXPORTS hook_textview_edge_declare, hook_textview_plan
;; IMPORTS svc/command_hook, gui/command_textnav, gui/hook_edges_gui, gui/widget
;; CAPS
;; OWNER saga:command
; Typed navigation delegates through the ordinary TEXTNAV registry handler.
; It does not inject input, open a form, or impersonate human confirmation.
hook_textview_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_textview]
    lea  rax, [rel str_htn_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_htn_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_htn_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_textview_plan]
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

hook_textview_plan:
    push r12
    push r13
    mov  r12, rsi
    mov  r13, rdx
    ; A registry refusal never executes TEXTNAV. Do not leave a prior native
    ; success ready for the wire reply when that happens.
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    cmp  edi, HOP_SET
    jne  .na
    mov  rdi, r12
    call hge_dec_full
    test edx, edx
    jz   .bad
    mov  rdi, r13
    call text_nav_key
    test edx, edx
    jz   .bad
    call command_hook_arg_reset
    mov  rdi, r12
    call command_hook_arg_str
    lea  rdi, [rel str_htn_space]
    call command_hook_arg_str
    mov  rdi, r13
    call command_hook_arg_str
    call wgt_out_reset
    lea  rax, [rel str_htn_verb]
    jmp  .out
.na:
    mov  edx, HOOK_PLAN_NA
    jmp  .none
.bad:
    mov  edx, HOOK_PLAN_BADARG
.none:
    xor  eax, eax
.out:
    pop  r13
    pop  r12
    ret

str_htn_name: db "textview", 0
str_htn_kind: db "service", 0
str_htn_verb: db "TEXTNAV", 0
str_htn_space: db " ", 0
str_htn_schema: db "inst=<textview_widget_id:u32> set=up|down|home|end|pageup|pagedown|numbers:TEXTNAV get=na list=na input=na cancel=na state=widget:<id>/value identity=live_type,full_birth,window_generation navigation=existing_keys_only content=readonly focus=unchanged human_confirmation=never native_authority=unchanged", 0
align 8
hook_edge_textview: times (HE_SZ / 8) dq 0
