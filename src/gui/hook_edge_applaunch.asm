;; MODULE gui/hook_edge_applaunch
;; LAYER 6
;; EXPORTS hook_applaunch_edge_declare, hook_applaunch_plan
;; IMPORTS svc/command_hook, gui/app_launch_flow, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. APPLAUNCH is read-only;
; no selector or local login authority is exposed.
hook_applaunch_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_applaunch]
    lea  rax, [rel str_halpr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_halpr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_halpr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_applaunch_plan]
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

; GET/OBSERVE applaunch. One cached read; selection is deliberately absent.
hook_applaunch_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call app_launch_flow_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_halpr_verb]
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
hook_edge_applaunch: times HE_SZ db 0
str_halpr_name: db "applaunch", 0
str_halpr_kind: db "desktop", 0
str_halpr_verb: db "APPLAUNCH", 0
str_halpr_schema: db "GET applaunch; OBSERVE applaunch [since=<u64>]. Cached initialized/phase/policy_shown/policy_focused/notice_shown/notice_focused/notice_kind only. Phase0..4 native AF_IDLE..AF_RETIRING,4294967295 unavailable. Notice kind0 none,1 starting,2 failed,3 stopped; exact bounded visible captured chrome lifetime/title. No package, attempt, owner identity, authority, timings, policy choices, activation or VM/lifecycle/input effects.",0
