;; MODULE gui/command_prefview
;; LAYER 6
;; EXPORTS prefview_declare, cmd_verb_prefview
;; IMPORTS svc/command, gui/start_programs, gui/settings_prefs, gui/widget, gui/window_mgmt, sec/session
;; CAPS
;; OWNER saga:command
; Read only the current live Settings page, through ordinary request authority.
prefview_declare:
    lea  rdi, [rel str_prefview_verb]
    lea  rsi, [rel cmd_verb_prefview]
    xor  edx, edx
    mov  ecx, ARGT_NONE
    xor  r8, r8
    xor  r9, r9
    call command_register_verb
    ret

cmd_verb_prefview:
    call cmd_handler_prologue
    push rbx
    push r12
    push r13
    mov  rbx, rdi
    mov  r12, rsi
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    mov  qword [r12 + RSP_VAL], 0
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
    mov  rdi, rbx
    call session_shell_request_principal
    mov  rsi, rax
    mov  edi, [rel stp_slot]
    call wmx_principal_may_act
    test eax, eax
    jnz  .owner
    movzx r13d, byte [rel stp_page]
    cmp  r13d, STP_PAGES
    jae  .bad
    lea  rdi, [rel str_prefview_ok]
    call wgt_out_str
    mov  edi, r13d
    call wgt_out_dec
    lea  rdi, [rel str_prefview_tail]
    call wgt_out_str
    mov  [r12 + RSP_VAL], r13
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
    lea  rdi, [rel str_prefview_refused]
    call wgt_out_str
.reply:
    mov  byte [rel wgt_out_ready], 1
    pop  r13
    pop  r12
    pop  rbx
    ret

str_prefview_verb: db "PREFVIEW", 0
str_prefview_ok: db " prefview=ok page=", 0
str_prefview_tail: db " pages=12 view=native saved=unchanged", 0
str_prefview_refused: db " prefview=refused", 0
