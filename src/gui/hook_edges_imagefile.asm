;; MODULE gui/hook_edges_imagefile
;; LAYER 6
;; EXPORTS hook_imagefile_edge_declare, hook_imagefile_plan
;; IMPORTS svc/command_hook, gui/command_imageopen, gui/hook_edges_gui, gui/widget
;; CAPS
;; OWNER saga:command
; Explicit file opening delegates through the ordinary IMAGEOPEN registry handler.
; The existing native view-only image viewer owns loading, form opening and painting.
hook_imagefile_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_imagefile]
    lea  rax, [rel str_hif_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hif_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hif_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_imagefile_plan]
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

hook_imagefile_plan:
    push r12
    push r13
    mov  r12, rsi
    mov  r13, rdx
    ; A registry refusal never executes IMAGEOPEN. Do not leave a prior native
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
    lea  rdi, [rel str_hif_space]
    call command_hook_arg_str
    mov  rdi, r13
    call command_hook_arg_str
    call wgt_out_reset
    lea  rax, [rel str_hif_verb]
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

str_hif_name: db "imagefile", 0
str_hif_kind: db "service", 0
str_hif_verb: db "IMAGEOPEN", 0
str_hif_space: db " ", 0
str_hif_schema: db "inst=<mount:u32> set=</absolute/path>:IMAGEOPEN get=na list=na input=na cancel=na state=open_status_only read=native_snapshot,max_24MiB window=new_native_view_only human_confirmation=never native_authority=unchanged", 0
align 8
hook_edge_imagefile: times (HE_SZ / 8) dq 0
