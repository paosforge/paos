;; MODULE gui/hook_edges_textfile
;; LAYER 6
;; EXPORTS hook_textfile_edge_declare, hook_textfile_plan
;; IMPORTS svc/command_hook, gui/command_textopen, gui/hook_edges_gui, gui/widget
;; CAPS
;; OWNER saga:command
; Explicit file opening delegates through the ordinary TEXTOPEN registry handler.
; The existing native read-once viewer owns loading, form opening and painting.
hook_textfile_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_textfile]
    lea  rax, [rel str_htf_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_htf_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_htf_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_textfile_plan]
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

hook_textfile_plan:
    push r12
    push r13
    mov  r12, rsi
    mov  r13, rdx
    ; A registry refusal never executes TEXTOPEN. Do not leave a prior native
    ; success ready for the wire reply when that happens.
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    cmp  edi, HOP_SET
    jne  .na
    mov  rdi, r12
    call hge_dec_full
    test edx, edx
    jz   .bad
    cmp  byte [r13], '/'
    jne  .bad
    call command_hook_arg_reset
    mov  rdi, r12
    call command_hook_arg_str
    lea  rdi, [rel str_htf_space]
    call command_hook_arg_str
    mov  rdi, r13
    call command_hook_arg_str
    call wgt_out_reset
    lea  rax, [rel str_htf_verb]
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

str_htf_name: db "textfile", 0
str_htf_kind: db "service", 0
str_htf_verb: db "TEXTOPEN", 0
str_htf_space: db " ", 0
str_htf_schema: db "inst=<mount:u32> set=</absolute/path>:TEXTOPEN get=na list=na input=na cancel=na state=native_counts_only read=once,max_1MiB window=existing_native_form human_confirmation=never native_authority=unchanged", 0
align 8
hook_edge_textfile: times (HE_SZ / 8) dq 0
