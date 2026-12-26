;; MODULE gui/hook_edge_wifipane
;; LAYER 6
;; EXPORTS hook_wifipane_edge_declare, hook_wifipane_plan
;; IMPORTS svc/command_hook, gui/wifi_local, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. WIFIPANE is read-only;
; no selector, credential action or private Wi-Fi authority is exposed.
hook_wifipane_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_wifipane]
    lea  rax, [rel str_hwpr_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hwpr_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hwpr_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_wifipane_plan]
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

; GET/OBSERVE wifipane. One cached read; selection is deliberately absent.
hook_wifipane_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rsi
    mov  r12, rdx
    push rdi
    sub  rsp, 8
    call wifi_pane_reply_retire
    add  rsp, 8
    pop  rdi
    cmp  edi, HOP_GET
    jne  .na
    cmp  byte [rbx], 0
    jne  .bad
    cmp  byte [r12], 0
    jne  .bad
    call command_hook_arg_reset
    lea  rax, [rel str_hwpr_verb]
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
hook_edge_wifipane: times HE_SZ db 0
str_hwpr_name: db "wifipane", 0
str_hwpr_kind: db "desktop", 0
str_hwpr_verb: db "WIFIPANE", 0
str_hwpr_schema: db "GET wifipane; OBSERVE wifipane [since=<u64>]. Current genuine Wi-Fi form public status label only, at most31bytes. Missing, retired, foreign, secret or disabled status label is unavailable. No credential, draft, profile, channel token, local gesture, save or connect operation. Form actions and their original local authority remain separate obligations.",0
