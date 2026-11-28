;; MODULE gui/command_prefcancel
;; LAYER 6
;; EXPORTS prefcancel_declare, cmd_verb_prefcancel
;; IMPORTS svc/command, gui/settings_prefs, gui/start_programs, gui/widget, gui/window_mgmt, sec/session
;; CAPS
;; OWNER saga:command
; Cancel previews on the currently open Settings Time and language page.
; The ordinary mutating registry gate and current window owner gate apply.
; This invokes the existing Cancel button and its synchronous idle handler.
; It never selects Apply/Reset, changes focus, creates a form or saves settings.
prefcancel_declare:
    lea  rdi, [rel str_prefcancel_verb]
    lea  rsi, [rel cmd_verb_prefcancel]
    xor  edx, edx
    mov  ecx, ARGT_NONE
    xor  r8, r8
    mov  r9, 1
    call command_register_verb
    ret

cmd_verb_prefcancel:
    call cmd_handler_prologue
    push rbx
    push r12
    mov  rbx, rdi
    mov  r12, rsi
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    call wgt_out_reset
    call session_shell_require_unlocked
    test eax, eax
    jnz  .locked
    mov  rax, [rbx + REQ_ARG]
    test rax, rax
    jz   .scan
    cmp  byte [rax], 0
    jne  .bad
.scan:
    call sp_settings_scan
    cmp  byte [rel stp_live], 1
    jne  .bad
    cmp  byte [rel stp_page], STP_PAGE_TIME
    jne  .bad
    mov  rdi, rbx
    call session_shell_request_principal
    mov  rsi, rax
    mov  edi, [rel stp_slot]
    call wmx_principal_may_act
    test eax, eax
    jnz  .owner
    mov  edi, [rel stp_ids + STP_W_CANCEL*4]
    call settings_prefs_click
    test eax, eax
    jz   .bad
    ; The exact Cancel button was selected; no deferred Apply/Reset is run.
    cmp  byte [rel stp_pending], STP_CANCEL
    jne  .bad
    call settings_prefs_tick
    lea  rdi, [rel str_prefcancel_ok]
    call wgt_out_str
    mov  qword [r12 + RSP_CODE], CMDE_OK
    jmp  .reply
.locked:
    mov  qword [r12 + RSP_CODE], CMDE_DESKTOP_LOCKED
    jmp  .refuse
.owner:
    mov  qword [r12 + RSP_CODE], CMDE_AUTHDENY
    jmp  .refuse
.bad:
    mov  qword [r12 + RSP_CODE], CMDE_BADARG
.refuse:
    lea  rdi, [rel str_prefcancel_refused]
    call wgt_out_str
.reply:
    mov  qword [r12 + RSP_VAL], 0
    mov  byte [rel wgt_out_ready], 1
    pop  r12
    pop  rbx
    ret

str_prefcancel_verb: db "PREFCANCEL", 0
str_prefcancel_ok: db " prefcancel=ok preview=discarded saved=unchanged", 0
str_prefcancel_refused: db " prefcancel=refused", 0
