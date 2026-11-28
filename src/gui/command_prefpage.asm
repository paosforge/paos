;; MODULE gui/command_prefpage
;; LAYER 6
;; EXPORTS prefpage_declare, cmd_verb_prefpage, prefpage_index
;; IMPORTS svc/command, gui/settings_prefs, gui/start_programs, gui/widget, gui/window_mgmt, sec/session
;; CAPS
;; OWNER saga:command
; Select an existing live Settings sidebar page through its normal click/tick.
; No form creation, preference save, Apply/Reset or fabricated human input.
prefpage_declare:
    lea  rdi, [rel str_prefpage_verb]
    lea  rsi, [rel cmd_verb_prefpage]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    mov  r9, 1
    call command_register_verb
    ret

cmd_verb_prefpage:
    call cmd_handler_prologue
    push rbx
    push r12
    push r13
    mov  rbx, rdi
    mov  r12, rsi
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    call wgt_out_reset
    call session_shell_require_unlocked
    test eax, eax
    jnz  .locked
    mov  rdi, [rbx + REQ_ARG]
    call prefpage_index
    test edx, edx
    jz   .bad
    mov  r13d, eax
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
    lea  rax, [rel stp_ids + STP_W_NAV0*4]
    mov  edi, [rax + r13*4]
    call settings_prefs_click
    test eax, eax
    jz   .bad
    cmp  byte [rel stp_pending], STP_PAGE
    jne  .bad
    cmp  byte [rel stp_page_new], r13b
    jne  .bad
    call settings_prefs_tick
    cmp  byte [rel stp_page], r13b
    jne  .bad
    lea  rdi, [rel str_prefpage_ok]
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
    lea  rdi, [rel str_prefpage_refused]
    call wgt_out_str
.reply:
    mov  qword [r12 + RSP_VAL], 0
    mov  byte [rel wgt_out_ready], 1
    pop  r13
    pop  r12
    pop  rbx
    ret

; Exact canonical decimal page token 0..11; no alias, truncation or overflow.
prefpage_index:
    xor  edx, edx
    test rdi, rdi
    jz   .out
    movzx eax, byte [rdi]
    sub  eax, '0'
    cmp  eax, 9
    ja   .out
    cmp  byte [rdi + 1], 0
    je   .yes
    cmp  eax, 1
    jne  .out
    movzx eax, byte [rdi + 1]
    sub  eax, '0'
    cmp  eax, 1
    ja   .out
    cmp  byte [rdi + 2], 0
    jne  .out
    add  eax, 10
.yes:
    mov  edx, 1
.out:
    ret

str_prefpage_verb: db "PREFPAGE", 0
str_prefpage_ok: db " prefpage=ok view=native saved=unchanged human_confirmation=never", 0
str_prefpage_refused: db " prefpage=refused", 0
