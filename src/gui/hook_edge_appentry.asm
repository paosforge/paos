;; MODULE gui/hook_edge_appentry
;; LAYER 6
;; EXPORTS hook_appentry_edge_declare, hook_appentry_plan
;; IMPORTS svc/command_hook, gui/app_launcher, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. APPENTRY is read-only;
; no selector or local login authority is exposed.
hook_appentry_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_appentry]
    lea  rax, [rel str_haer_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_haer_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_haer_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_appentry_plan]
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

; GET/OBSERVE appentry. One cached read; selection is deliberately absent.
hook_appentry_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call app_launcher_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_haer_verb]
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
hook_edge_appentry: times HE_SZ db 0
str_haer_name: db "appentry", 0
str_haer_kind: db "desktop", 0
str_haer_verb: db "APPENTRY", 0
str_haer_schema: db "GET appentry; OBSERVE appentry [since=<u64>]. Cached initialized/entry_shown/status only; status0..6 native AL_IDLE..AL_STOPPED,4294967295 unavailable. Entry shown requires live bounded exact desktop button identity and visible layer0. No package handle, attempt, snapshot, identity, authority, launch eligibility, image, fresh trust, publication, queue, input or lifecycle effects.",0
