;; MODULE gui/hook_edge_updatespane
;; LAYER 6
;; EXPORTS hook_updatespane_edge_declare, hook_updatespane_plan
;; IMPORTS svc/command_hook, gui/settings_updates, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. UPDATESPANE is read-only;
; no selector, update action or private backend authority is exposed.
hook_updatespane_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_updatespane]
    lea  rax, [rel str_hupr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hupr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hupr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_updatespane_plan]
    mov  [rbx + HE_PLAN], rax
    mov  qword [rbx + HE_POST], 0
    lea  rax, [rel gui_out_buf]
    mov  [rbx + HE_OBUF], rax
    lea  rax, [rel gui_out_ready]
    mov  [rbx + HE_OREADY], rax
    lea  rax, [rel str_hupr_witness]
    mov  [rbx + HE_WITNESS], rax
    mov  rdi, rbx
    call command_hook_edge_register
    pop  rbx
    ret

; GET/OBSERVE updatespane. One cached read; selection is deliberately absent.
hook_updatespane_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call updates_pane_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hupr_verb]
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
hook_edge_updatespane: times HE_SZ db 0
str_hupr_name: db "updatespane", 0
str_hupr_kind: db "desktop", 0
str_hupr_verb: db "UPDATESPANE", 0
; The record holds every phase, status and serial behind both texts; never the clock.
str_hupr_witness: db " UPDATESPANE status=", 0, " update_check_record=", 0, 0
str_hupr_schema: db "GET updatespane; OBSERVE updatespane [since=<u64>]. Original bounded public Updates status, checked-age text and UCO1 check counters, preserving original native local-session freshness refusal during dispatch. Expired and Not checked never claim current, available, staged or installed. No backend/request/result/policy/consent injection, update check, download, scheduling, restart or private identity access. Forms and other Updates helpers remain separate obligations.",0
