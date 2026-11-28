;; MODULE gui/command_textopen
;; LAYER 6
;; EXPORTS text_open_declare, cmd_verb_textopen
;; IMPORTS svc/command, gui/text_view, gui/widget, gui/window_mgmt, gui/start_programs, sec/session
;; CAPS
;; OWNER saga:command
; TEXTOPEN <mount:u32> </absolute/path>: the existing owner-bound read-once
; Text Viewer open. Explicit mount only; ordinary registry/source authority.
; Counts only in replies, never file bytes/names. Native load/form/paint owns
; errors, read cap, instance binding and confirmation disarm unchanged.
text_open_declare:
    lea  rdi, [rel str_textopen_verb]
    lea  rsi, [rel cmd_verb_textopen]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    mov  r9, 1
    call command_register_verb
    ret

cmd_verb_textopen:
    call cmd_handler_prologue
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov  rbx, rdi
    mov  r12, rsi
    mov  byte [rel wgt_out_ready], 0
    mov  byte [rel wgt_out_buf], 0
    call wgt_out_reset
    call session_shell_require_unlocked
    test eax, eax
    jnz  .locked
    mov  rdx, [rbx + REQ_ARG]
    test rdx, rdx
    jz   .bad
    xor  r13d, r13d
    xor  ecx, ecx
    cmp  byte [rdx], '0'
    jne  .digit
    cmp  byte [rdx + 1], ' '
    jne  .bad
.digit:
    movzx eax, byte [rdx]
    sub  eax, '0'
    cmp  eax, 9
    ja   .digits_end
    cmp  ecx, 10
    jae  .bad
    imul r13, r13, 10
    add  r13, rax
    mov  eax, 0xffffffff
    cmp  r13, rax
    ja   .bad
    inc  ecx
    inc  rdx
    jmp  .digit
.digits_end:
    test ecx, ecx
    jz   .bad
    cmp  byte [rdx], ' '
    jne  .bad
    lea  r14, [rdx + 1]
    cmp  byte [r14], '/'
    jne  .bad
    xor  r15d, r15d
.path:
    movzx eax, byte [r14 + r15]
    test eax, eax
    jz   .scan
    cmp  r15d, 255                     ; bounded counted native VFS operand
    jae  .bad
    cmp  eax, 32
    jb   .bad
    cmp  eax, 127
    je   .bad
    inc  r15d
    jmp  .path
.scan:
    ; Keep the existing WM principal policy for a current form, including chrome.
    ; If absent, the native loader creates/raises its owner-bound form itself.
    call sp_text_scan
    cmp  byte [rel tv_live], 1
    jne  .open
    mov  rdi, rbx
    call session_shell_request_principal
    mov  rsi, rax
    mov  edi, [rel tv_slot]
    call wmx_principal_may_act
    test eax, eax
    jnz  .owner
.open:
    mov  edi, r13d
    mov  rsi, r14
    mov  edx, r15d
    call text_view_open
    test eax, eax
    jnz  .bad
    mov  edi, [rel tv_ids + TV_W_VIEW*4]
    lea  rsi, [rel str_textopen_value]
    call text_view_get
    test rax, rax
    jz   .bad
    mov  r15, rax
    lea  rdi, [rel str_textopen_ok]
    call wgt_out_str
    mov  rdi, r15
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
    lea  rdi, [rel str_textopen_refused]
    call wgt_out_str
.reply:
    mov  qword [r12 + RSP_VAL], 0
    mov  byte [rel wgt_out_ready], 1
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

str_textopen_verb: db "TEXTOPEN", 0
str_textopen_value: db "value", 0
str_textopen_ok: db " textopen=ok ", 0
str_textopen_refused: db " textopen=refused", 0
