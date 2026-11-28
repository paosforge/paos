;; MODULE gui/command_textnav
;; LAYER 6
;; EXPORTS text_nav_declare, cmd_verb_textnav, text_nav_key
;; IMPORTS svc/command, gui/text_view, gui/widget, gui/window_mgmt, gui/start_programs, sec/session
;; CAPS
;; OWNER saga:command
; TEXTNAV <view-widget-id> <key>: only the existing read-only Text Viewer navigation.
; No file open/read, form creation, focus change, content write or human confirmation.
; The ordinary mutating registry gate and the window's principal gate apply.
text_nav_declare:
    lea  rdi, [rel str_textnav_verb]
    lea  rsi, [rel cmd_verb_textnav]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    mov  r9, 1
    call command_register_verb
    ret

cmd_verb_textnav:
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
    ; Canonical u32 followed by exactly one space. Never wrap a large ID into
    ; a live slot, truncate an argument, or accept a second operation.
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
    lea  rdi, [rdx + 1]
    call text_nav_key
    test edx, edx
    jz   .bad
    mov  r14d, eax
    ; Same read-only live-form discovery as the physical key filter. A fresh
    ; Text Viewer window has not necessarily received any human key or click.
    call sp_text_scan
    ; Passive getter validates full allocator birth, window generation, type,
    ; live instance and navigation bounds. It never binds a reused slot.
    mov  edi, r13d
    lea  rsi, [rel str_textnav_state]
    call text_view_get
    test rax, rax
    jz   .bad
    mov  rdi, rbx
    call session_shell_request_principal
    mov  rsi, rax
    mov  edi, [rel tv_slot]
    call wmx_principal_may_act
    test eax, eax
    jnz  .owner
    mov  edi, r13d
    mov  eax, r14d
    call text_view_key
    test eax, eax
    jz   .bad
    mov  edi, r13d
    lea  rsi, [rel str_textnav_state]
    call text_view_get
    test rax, rax
    jz   .bad
    mov  r15, rax
    lea  rdi, [rel str_textnav_ok]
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
    lea  rdi, [rel str_textnav_refused]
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

; One exact, NUL-terminated token -> EAX native GUI key, EDX valid.
; Excludes Enter/Space and their focus-dependent button activation.
; Numbers toggles only the native view-only gutter, like the existing N key.
text_nav_key:
    push rbx
    push r12
    mov  r12, rdi
    lea  rbx, [rel text_nav_keys]
.next:
    mov  eax, [rbx]
    test eax, eax
    jz   .no
    mov  rdi, r12
    lea  rsi, [rbx + 4]
    call strcmp
    test eax, eax
    jz   .yes
    add  rbx, 16
    jmp  .next
.yes:
    mov  eax, [rbx]
    mov  edx, 1
    jmp  .out
.no:
    xor  edx, edx
.out:
    pop  r12
    pop  rbx
    ret

str_textnav_verb: db "TEXTNAV", 0
str_textnav_state: db "value", 0
str_textnav_ok: db " textnav=ok ", 0
str_textnav_refused: db " textnav=refused", 0
align 8
text_nav_keys:
%macro TEXT_NAV_KEY 2
    dd %1
    %%name: db %2, 0
    times 12-($-%%name) db 0
%endmacro
    TEXT_NAV_KEY GUI_KEY_UP, "up"
    TEXT_NAV_KEY GUI_KEY_DOWN, "down"
    TEXT_NAV_KEY GUI_KEY_HOME, "home"
    TEXT_NAV_KEY GUI_KEY_END, "end"
    TEXT_NAV_KEY GUI_KEY_PGUP, "pageup"
    TEXT_NAV_KEY GUI_KEY_PGDN, "pagedown"
    TEXT_NAV_KEY 'n', "numbers"
    dd 0
