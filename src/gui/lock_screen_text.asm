;; MODULE gui/lock_screen_text
%include "core/abi/build_profile.inc"
;; LAYER 6
;; PURPOSE Paint fixed public lock-card records through the trusted catalog.
;; EXPORTS lock_card_owner_disclosure, lock_card_text_draw
;; IMPORTS gui/clock_paint, gui/lock_screen, gui/lock_identity, gui/widget, gui/l10n_paint, gui/res_pack_boot, gui/window, gui/chat_app, core/lib/str, sec/principal, boot/gop, gui/accessibility
;; CAPS
;; OWNER saga:login_surfaces
;; CONTEXT: bsp_only

; Stock label/button callback: R12 row, RDI already escaped/form-normalized
; native text, R8/R9 position, EBX foreground, ECX background, R11 max cells.
; Both the actual row address and exact native literal must match. A runtime
; value, another widget/window, the internal auth id, layout and secret editor
; retain the stock escaped path. Catalog bytes NEVER enter WGI_VAL.
; Preserves input registers except RAX and the single-line painter's R8.
; Enlarge only public caption pixels AFTER the catalog/escaped painter has
; admitted and rendered them. No catalog bytes, secret field or input state
; enter this path. The private editor and the clock/avatar keep their painters.
lock_card_text_draw:
    cmp byte [rel accessibility_larger], 0
    je lock_card_text_draw_native
    cmp dword [r12 + WGI_WIN], LOCK_SLOT
    jne lock_card_text_draw_native
    cmp dword [r12 + WGI_TYPE], WGT_TYPE_BUTTON
    je .public
    cmp dword [r12 + WGI_TYPE], WGT_TYPE_LABEL
    jne lock_card_text_draw_native
.public:
    push rbx
    push rcx
    push rdx
    push rdi
    push rsi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    ; Require an actual resident public caption, not an ambient window id.
    mov eax, [rel lock_widget_first]
    imul rax, WGI_SZ
    lea rdx, [rel wgt_tbl]
    add rax, rdx
    mov rdx, r12
    sub rdx, rax
    jb .ordinary
    mov rax, rdx
    xor edx, edx
    mov ecx, WGI_SZ
    div rcx
    test edx, edx
    jnz .ordinary
    cmp eax, LOCK_FORM_WIDGETS
    jae .ordinary
    cmp eax, 2
    je .geometry
    cmp eax, 3
    je .geometry
    cmp eax, 5
    je .geometry
    cmp eax, 7
    je .geometry
    cmp eax, 8
    je .geometry
    cmp eax, 9
    je .geometry
    cmp eax, 13
    jb .ordinary
.geometry:
    mov r13d, eax
    ; Whole widget and scanline bounds precede every new framebuffer access.
    mov eax, [r12 + WGI_X]
    test eax, eax
    js .ordinary
    mov edx, [r12 + WGI_Y]
    test edx, edx
    js .ordinary
    mov ecx, [r12 + WGI_W]
    test ecx, ecx
    jle .ordinary
    add rax, rcx
    mov ecx, [rel fb_width]
    cmp rax, rcx
    ja .ordinary
    mov eax, [r12 + WGI_H]
    cmp eax, 19
    jb .ordinary
    add rdx, rax
    mov ecx, [rel fb_height]
    cmp rdx, rcx
    ja .ordinary
    mov eax, [rel fb_stride]
    cmp eax, [rel fb_width]
    jb .ordinary
    cmp qword [rel fb_base], 0
    je .ordinary
    ; Labels retain their origin; buttons get an eight-pixel body inset and
    ; a centered 19-pixel baseline. Their stock border/focus paint stays put.
    cmp dword [r12 + WGI_TYPE], WGT_TYPE_BUTTON
    jne .origin
    mov r8d, [r12 + WGI_X]
    add r8d, 8
    mov r9d, [r12 + WGI_H]
    sub r9d, 19
    shr r9d, 1
    add r9d, [r12 + WGI_Y]
.origin:
    cmp r8d, [r12 + WGI_X]
    jl .ordinary
    cmp r9d, [r12 + WGI_Y]
    jl .ordinary
    mov eax, [r12 + WGI_X]
    add eax, [r12 + WGI_W]
    cmp dword [r12 + WGI_TYPE], WGT_TYPE_BUTTON
    jne .width
    sub eax, 8
.width:
    sub eax, r8d
    jle .ordinary
    xor edx, edx
    mov ecx, 9
    div ecx
    cmp eax, r11d
    cmova eax, r11d
    test eax, eax
    jz .ordinary
    mov r11d, eax
    mov [rsp + 8], eax
    imul eax, 9
    mov [rsp + 16], eax
    mov eax, 1
    cmp r13d, 8
    jne .rows
    mov eax, [r12 + WGI_Y]
    add eax, [r12 + WGI_H]
    sub eax, r9d
    xor edx, edx
    mov ecx, 19
    div ecx
.rows:
    mov [rsp + 12], eax
    imul eax, 19
    mov [rsp + 20], eax
    add eax, r9d
    mov edx, [r12 + WGI_Y]
    add edx, [r12 + WGI_H]
    cmp eax, edx
    ja .ordinary
    mov [rsp], r8d
    mov [rsp + 4], r9d
    ; Restore colour arguments used above while keeping the bounded cell cap.
    mov ebx, [rsp + 128]
    mov ecx, [rsp + 120]
    call lock_card_text_draw_native
    mov r13, [rel fb_base]
    mov r14d, [rel fb_stride]
    shl r14, 2
    mov eax, [rsp + 4]
    imul rax, r14
    add r13, rax
    mov eax, [rsp]
    lea r13, [r13 + rax*4]
    mov r15d, [rsp + 20]
    ; Reverse in-place expansion cannot overwrite a still-unread source pixel.
.y:
    dec r15d
    mov eax, r15d
    imul eax, 16
    xor edx, edx
    mov ecx, 19
    div ecx
    imul rax, r14
    lea rbx, [r13 + rax]
    mov eax, r15d
    imul rax, r14
    lea rdi, [r13 + rax]
    mov esi, [rsp + 16]
.x:
    dec esi
    mov eax, esi
    shl eax, 3
    xor edx, edx
    mov ecx, 9
    div ecx
    mov eax, [rbx + rax*4]
    mov [rdi + rsi*4], eax
    test esi, esi
    jnz .x
    test r15d, r15d
    jnz .y
    jmp .out
.ordinary:
    ; Unqualified geometry uses the existing stock painter and its clipping.
    ; Restore its complete argument set, including origins changed above.
    mov r8, [rsp + 88]
    mov r9, [rsp + 80]
    mov r11, [rsp + 64]
    mov rbx, [rsp + 128]
    mov rcx, [rsp + 120]
    call lock_card_text_draw_native
.out:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rsi
    pop rdi
    pop rdx
    pop rcx
    pop rbx
    ret

lock_card_text_draw_native:
    push rdi
    push rsi
    push rdx
    push r10
    push r11
    push rbx
    push rcx
    push r13
    push r14
    cmp  dword [r12 + WGI_WIN], LOCK_SLOT
    jne  .native
    mov  r13, rdi
    call lock_identity_avatar_draw     ; exact avatar row and current public initial only
    test eax, eax
    jnz  .out
    lea  r14, [rel lock_card_text_records]
.next:
    mov  eax, [r14]
    cmp  eax, -1
    je   .native
    add  eax, [rel lock_widget_first]
    imul rax, rax, WGI_SZ
    lea  rdx, [rel wgt_tbl]
    add  rax, rdx
    cmp  r12, rax
    jne  .advance
    mov  rdi, r13
    lea  rsi, [rel lock_card_text_records]
    add  rsi, [r14 + 8]
    push rcx                           ; strcmp consumes CL
    call strcmp
    pop  rcx
    test eax, eax
    jz   .matched
.advance:
    add  r14, 16
    jmp  .next
.matched:
    ; Repaint the whole mapped label so a shorter translation/status cannot
    ; leave old glyphs, including its second wrapped row. Stock buttons have
    ; already painted their state-dependent fill, border and focus affordance.
    mov  eax, [r14]
    cmp  eax, 7
    je   .paint
    cmp  eax, 9
    je   .paint
    cmp  eax, 13
    je   .paint
    push rbx
    push r10
    push r11
    mov  ebx, ecx
    mov  r10d, [r12 + WGI_W]
    mov  r11d, [r12 + WGI_H]
    call wgt_fill_rect
    pop  r11
    pop  r10
    pop  rbx
.paint:
    mov  edi, [r14 + 4]
    lea  rsi, [rel lock_card_text_records]
    add  rsi, [r14 + 8]
    cmp  dword [r14], 8
    je   .wrap
    cmp  dword [r14], 2
    je   .center
    call l10n_paint
    jmp  .out
.center:
    call l10n_paint_center
    jmp  .out
.wrap:
    cmp byte [rel accessibility_larger], 0
    je .ordinary_wrap
    mov r10d, r11d
    mov eax, [r12 + WGI_Y]
    add eax, [r12 + WGI_H]
    sub eax, r9d
    xor edx, edx
    mov r11d, 19
    div r11d
    mov r11d, eax
    call l10n_paint_wrap
    jmp .out
.ordinary_wrap:
    mov  r10d, [r12 + WGI_W]
    shr  r10d, 3
    mov  r11d, [r12 + WGI_H]
    shr  r11d, 4
    call l10n_paint_wrap
.out:
    pop  r14
    pop  r13
    pop  rcx
    pop  rbx
    pop  r11
    pop  r10
    pop  rdx
    pop  rsi
    pop  rdi
    ret
.native:
    pop  r14
    pop  r13
    pop  rcx
    pop  rbx
    pop  r11
    pop  r10
    pop  rdx
    pop  rsi
    pop  rdi
    call clock_paint_lock_mark
    jmp  wgt_public_caption_draw

; Fixed public disclosure; no inline widget buffer can truncate this text.
; A single logical line wraps in the clock band during first-owner setup.
lock_card_owner_disclosure:
    call principal_first_owner_available
    cmp eax, 1
    jne .out
    push rbx
    mov r8d, 12
    mov r9d, 12
    mov r10d, [rel fb_width]
    sub r10d, 24
    mov r11d, 64
    mov ebx, GUI_TOK_CONTROL_BG
    call wgt_fill_rect
    mov r8d, 20
    mov r9d, 20
    mov r10d, [rel fb_width]
    sub r10d, 40
    shr r10d, 3
    mov r11d, 3
    mov ebx, GUI_TOK_CONTROL_TEXT
    mov ecx, GUI_TOK_CONTROL_BG
    lea rsi, [rel prin_stage_disclosure]
    mov edi, L10N_ID_prin_stage_disclosure
    call l10n_paint_wrap
    pop rbx
.out:
    ret

; Fixed English anchors for the form's normalized public declarations.
str_lock_password_display: db "Password",0
str_lock_forgot_display: db "Forgot password?",0
str_lock_back_display: db "Back to sign-in",0
align 8
lock_card_text_records:
%macro LOCK_CARD_TEXT 2
    dd %1, L10N_ID_%2
    dq %2 - lock_card_text_records     ; image-relative, never a baked RVA pointer
%endmacro
    LOCK_CARD_TEXT 2, str_lock_owner_display
    LOCK_CARD_TEXT 2, str_lock_card_setup
    LOCK_CARD_TEXT 3, str_lock_password_display
    LOCK_CARD_TEXT 7, str_lock_signin
    LOCK_CARD_TEXT 7, str_lock_stage
    LOCK_CARD_TEXT 8, str_lock_prompt
%if !PAOS_PUBLIC_BUILD
    LOCK_CARD_TEXT 8, str_lock_prompt_files
%endif
    LOCK_CARD_TEXT 8, str_lock_retry
    LOCK_CARD_TEXT 8, str_lock_setup
    LOCK_CARD_TEXT 8, str_lock_change_not_applied
    LOCK_CARD_TEXT 8, str_lock_setup_not_applied
    LOCK_CARD_TEXT 8, str_lock_card_recovery
    LOCK_CARD_TEXT 9, str_lock_forgot_display
    LOCK_CARD_TEXT 13, str_lock_back_display
    dd -1, 0
    dq 0
%unmacro LOCK_CARD_TEXT 2

%include "gui/lock_identity.asm"
