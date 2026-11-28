;; MODULE gui/hook_edge_calendar
;; LAYER 6
;; EXPORTS hook_calendar_edge_declare, hook_calendar_plan
;; IMPORTS svc/command_hook, gui/calendar, gui/command_gui
;; CAPS
;; OWNER saga:command
; Plan only: the sole HOOK nested dispatcher retains the caller's original
; source, principal, capability and single-use ticket. Native CALENDAR owns
; every lock, desktop binding, visibility and year-boundary decision.
hook_calendar_edge_declare:
    push rbx
    lea  rbx, [rel hook_edge_calendar]
    lea  rax, [rel str_hcal_name]
    mov  [rbx + HE_NAME], rax
    lea  rax, [rel str_hcal_kind]
    mov  [rbx + HE_KIND], rax
    lea  rax, [rel str_hcal_schema]
    mov  [rbx + HE_SCHEMA], rax
    lea  rax, [rel hook_calendar_plan]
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

; GET/OBSERVE calendar; SET calendar open|close|previous|next|today.
; Exactly one instance, no extra words, no date-setting or auth operation.
hook_calendar_plan:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rdx
    mov  r12d, edi
    call calendar_reply_retire
    cmp  byte [rsi], 0
    jne  .bad
    cmp  r12d, HOP_GET
    je   .get
    cmp  r12d, HOP_SET
    jne  .na
    lea  r12, [rel str_hcal_actions]
.action:
    cmp  byte [r12], 0
    je   .bad
    mov  rdi, rbx
    mov  rsi, r12
    call strcmp
    test eax, eax
    jz   .plan
.skip:
    inc  r12
    cmp  byte [r12 - 1], 0
    jne  .skip
    jmp  .action
.get:
    cmp  byte [rbx], 0
    jne  .bad
    lea  r12, [rel str_hcal_status]
.plan:
    call command_hook_arg_reset
    mov  rdi, r12
    call command_hook_arg_str
    lea  rax, [rel str_hcal_verb]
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
hook_edge_calendar: times HE_SZ db 0
str_hcal_name: db "calendar", 0
str_hcal_kind: db "desktop", 0
str_hcal_verb: db "CALENDAR", 0
str_hcal_status: db "status", 0
str_hcal_actions: db "open",0,"close",0,"previous",0,"next",0,"today",0,0
str_hcal_schema: db "GET calendar; OBSERVE calendar [since=<u64>]; SET calendar open|close|previous|next|today. One read-only month flyout, years 1970..9999. Native owner/session gates apply; no date setting or unlock.",0
