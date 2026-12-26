;; MODULE gui/lock_keyboard
;; LAYER 6
;; PURPOSE Public on-screen keys edit only the lock card's private masked field.
;; EXPORTS lock_osk_layout, lock_osk_activate, lock_osk_tab, lock_osk_from_settings
;; IMPORTS gui/lock_screen, gui/lock_screen_card, gui/lock_backdrop, gui/widget, gui/window, gui/wm_pointer, boot/gop, sec/session, gui/accessibility, gui/input_route, dev/input/ps2
;; OWNER saga:accessibility

; Stock buttons, not keyboard-device approval. The same secret editor owns
; bytes, masking, sticky taint and revision. No command, clipboard or new
; authentication route. ESI=0 pointer activation, 1 actual key activation.
lock_osk_activate:
    cmp byte [rel session_locked], SESSION_LOCKED
    jne .no
    cmp dword [rel wm_focus], LOCK_SLOT
    jne .no
    cmp byte [rel lock_card_help], 0
    jne .no
    mov eax, edi
    sub eax, [rel lock_widget_first]
    cmp eax, LOCK_OSK_ENTRY
    jb .no
    cmp eax, LOCK_FORM_WIDGETS
    jae .no
    push rbx
    push r12
    mov ebx, eax
    mov r12d, esi
    call wgt_slot_ptr
    test dword [rax + WGI_FLAGS], 1
    jz .not_shown
    cmp ebx, LOCK_LANGUAGE
    je .language
    cmp ebx, LOCK_OSK_ENTRY
    je .open
    cmp byte [rel lock_osk_open], 1
    jne .not_shown
    cmp ebx, LOCK_OSK_CLOSE
    je .close
    cmp ebx, LOCK_OSK_CONTRAST
    je .contrast
    cmp ebx, LOCK_OSK_LARGER
    je .larger
    cmp ebx, LOCK_OSK_SHIFT
    je .shift
    cmp ebx, LOCK_OSK_BACK
    je .back
    mov eax, ' '
    cmp ebx, LOCK_OSK_SPACE
    je .edit
    sub ebx, LOCK_OSK_FIRST
    cmp ebx, LOCK_OSK_KEYS
    jae .not_shown
    lea rax, [rel lock_osk_lower]
    cmp byte [rel lock_osk_shift], 0
    je .character
    lea rax, [rel lock_osk_upper]
.character:
    movzx eax, byte [rax + rbx]
    jmp .edit
.back:
    mov eax, GUI_KEY_BACKSPACE
.edit:
    mov edi, [rel lock_widget_first]
    add edi, 6
    test r12d, r12d
    jnz .key
    call wgt_secret_pointer_key
    jmp .paint
.key:
    call wgt_secret_key
    jmp .paint
.shift:
    xor byte [rel lock_osk_shift], 1
    jmp .paint
.contrast:
    ; Presentation only: the existing backing renderer owns this setting.
    ; Secret bytes/revision, input provenance and session authority stay put.
    movzx edi, byte [rel lock_card_contrast]
    xor edi, 1
    call lock_card_contrast_set
    jmp .paint
.larger:
    xor byte [rel accessibility_larger], 1
    jmp .paint
.language:
    ; A local gesture selects only the session layout. The saved preference,
    ; display catalog and authentication authority are never changed here.
    test r12d, r12d
    jnz .language_key
    cmp byte [rel wm_pointer_origin], WM_PTR_ORIGIN_HUMAN
    jne .not_shown
    jmp .language_human
.language_key:
    cmp byte [rel input_key_origin], KO_HUMAN
    jne .not_shown
.language_human:
    push r13
    movzx r12d, byte [rel input_layout_id]
    mov ebx, r12d
    mov r13d, 4
.language_next:
    inc ebx
    and ebx, 3
    cmp ebx, r12d
    je .language_done
    mov edi, ebx
    call input_layout_selectable
    test eax, eax
    jnz .language_select
    dec r13d
    jnz .language_next
    jmp .language_done
.language_select:
    mov edi, ebx
    call input_layout_set
    movzx eax, byte [rel input_layout_id]
    cmp eax, r12d
    je .language_done
    ; Discard bytes typed under the previous mapping, including pending submit.
    call wgt_secret_clear
    call lock_screen_layout_tag
.language_done:
    pop r13
    jmp .paint
.open:
    mov byte [rel lock_osk_open], 1
    jmp .field
.close:
    call lock_card_state
.field:
    mov eax, [rel lock_widget_first]
    add eax, 6
    mov [rel wgt_focus_id], eax
    mov [rel wgt_focus_by_win + LOCK_SLOT*4], eax
.paint:
    ; An edit or layout gesture invalidates a previously queued activation.
    mov byte [rel lock_submit_pending], 0
    mov byte [rel lock_submit_human], 0
    call lock_screen_paint
    pop r12
    pop rbx
    mov eax, 1
    ret
.not_shown:
    pop r12
    pop rbx
.no:
    xor eax, eax
    ret

; Called after stock card placement. Closed: one secondary entry, keys hidden.
; Open: contained 600x328 panel fits the same 640x480 minimum, including the
; setup disclosure at y20..84. No cumulative resize, overlap or hidden hitbox.
lock_osk_layout:
    push rbx
    push r12
    push r13
    push r14
    mov ebx, LOCK_OSK_ENTRY
    mov r12d, [rel fb_width]
    sub r12d, 360
    sar r12d, 1
    add r12d, 20
    mov edi, [rel lock_widget_first]
    inc edi
    call wgt_slot_ptr
    mov r13d, [rax + WGI_Y]
    add r13d, 242
    mov edi, [rel lock_widget_first]
    add edi, LOCK_OSK_ENTRY
    call wgt_slot_ptr
    mov [rax + WGI_X], r12d
    mov [rax + WGI_Y], r13d
    mov dword [rax + WGI_W], 168
    cmp byte [rel accessibility_larger], 0
    je .entry_height
    mov dword [rax + WGI_W], 200
.entry_height:
    mov dword [rax + WGI_H], 28
    xor ecx, ecx
    cmp byte [rel lock_card_help], 0
    sete cl
    cmp byte [rel lock_osk_open], 0
    je .entry
    xor ecx, ecx
.entry:
    mov [rax + WGI_FLAGS], ecx
    mov ebx, LOCK_OSK_FIRST
.visibility:
    mov edi, [rel lock_widget_first]
    add edi, ebx
    call wgt_slot_ptr
    movzx ecx, byte [rel lock_osk_open]
    cmp byte [rel lock_card_help], 0
    je .visible
    xor ecx, ecx
.visible:
    mov [rax + WGI_FLAGS], ecx
    inc ebx
    cmp ebx, LOCK_OSK_LARGER + 1
    jb .visibility
    cmp byte [rel lock_osk_open], 1
    jne .language_layout
    cmp byte [rel lock_card_help], 0
    jne .language_layout
    mov r12d, [rel fb_width]
    sub r12d, 600
    sar r12d, 1
    mov r13d, [rel fb_height]
    sub r13d, 328
    sar r13d, 1
    cmp r13d, 88
    jge .panel
    mov r13d, 88
.panel:
    xor ebx, ebx
.stock:
    inc ebx
    mov edi, [rel lock_widget_first]
    add edi, ebx
    call wgt_slot_ptr
    cmp ebx, 1
    je .backing
    cmp ebx, 2
    je .owner
    cmp ebx, 3
    je .password_label
    cmp ebx, 5
    je .layout_label
    cmp ebx, 6
    je .secret
    cmp ebx, 7
    je .submit
    cmp ebx, 8
    je .status
    mov dword [rax + WGI_FLAGS], 0
    jmp .next_stock
.backing:
    mov ecx, 0
    mov edx, 0
    mov r8d, 600
    mov r9d, 328
    jmp .rect
.owner:
    mov ecx, 20
    xor edx, edx
    mov r8d, 560
    mov r9d, 24
    jmp .rect
.password_label:
    mov ecx, 20
    mov edx, 26
    mov r8d, 240
    mov r9d, 20
    jmp .rect
.layout_label:
    mov ecx, 532
    mov edx, 26
    mov r8d, 48
    mov r9d, 20
    jmp .rect
.secret:
    mov ecx, 20
    mov edx, 50
    mov r8d, 560
    mov r9d, 32
    jmp .rect
.submit:
    mov ecx, 544
    mov edx, 53
    mov r8d, 32
    mov r9d, 26
    jmp .rect
.status:
    mov ecx, 20
    mov edx, 86
    mov r8d, 560
    mov r9d, 40
.rect:
    add ecx, r12d
    add edx, r13d
    mov [rax + WGI_X], ecx
    mov [rax + WGI_Y], edx
    mov [rax + WGI_W], r8d
    mov [rax + WGI_H], r9d
    mov dword [rax + WGI_FLAGS], 1
.next_stock:
    cmp ebx, 13
    jb .stock
    xor ebx, ebx
.keys:
    mov edi, [rel lock_widget_first]
    add edi, LOCK_OSK_FIRST
    add edi, ebx
    call wgt_slot_ptr
    mov r14, rax
    mov eax, ebx
    xor edx, edx
    mov ecx, 13
    div ecx
    imul ecx, edx, 43
    add ecx, r12d
    add ecx, 20
    mov [r14 + WGI_X], ecx
    imul eax, eax, 32
    add eax, r13d
    add eax, 132
    mov [r14 + WGI_Y], eax
    mov dword [r14 + WGI_W], 40
    ; The chrome security painter spells backslash as \x5C. This
    ; last-column key needs room for all four escaped caption glyphs.
    cmp ebx, 25
    jne .key_height
    mov dword [r14 + WGI_W], 56
.key_height:
    mov dword [r14 + WGI_H], 32
    lea rax, [rel lock_osk_lower]
    cmp byte [rel lock_osk_shift], 0
    je .label
    lea rax, [rel lock_osk_upper]
.label:
    mov al, [rax + rbx]
    mov [rel lock_osk_label], al
    lea rsi, [rel lock_osk_label]
    mov edi, [rel lock_widget_first]
    add edi, LOCK_OSK_FIRST
    add edi, ebx
    call wgt_set_text
    inc ebx
    cmp ebx, LOCK_OSK_KEYS
    jb .keys
    mov ebx, LOCK_OSK_SPACE
.actions:
    mov edi, [rel lock_widget_first]
    add edi, ebx
    call wgt_slot_ptr
    mov ecx, ebx
    sub ecx, LOCK_OSK_SPACE
    lea rdx, [rel lock_osk_action_rects]
    mov r8d, [rdx + rcx*8 + 4]
    mov ecx, [rdx + rcx*8]
    add ecx, r12d
    mov [rax + WGI_X], ecx
    lea ecx, [r13d + 276]
    mov [rax + WGI_Y], ecx
    mov [rax + WGI_W], r8d
    mov dword [rax + WGI_H], 32
    inc ebx
    cmp ebx, LOCK_OSK_LARGER + 1
    jb .actions
    mov edi, [rel lock_widget_first]
    add edi, LOCK_OSK_CONTRAST
    lea rsi, [rel lock_osk_contrast_off]
    cmp byte [rel lock_card_contrast], 0
    je .contrast_text
    lea rsi, [rel lock_osk_contrast_on]
.contrast_text:
    call wgt_set_text
    mov edi, [rel lock_widget_first]
    add edi, LOCK_OSK_LARGER
    lea rsi, [rel lock_osk_larger_off]
    cmp byte [rel accessibility_larger], 0
    je .larger_text
    lea rsi, [rel lock_osk_larger_on]
.larger_text:
    call wgt_set_text
.language_layout:
    mov edi, [rel lock_widget_first]
    add edi, LOCK_LANGUAGE
    call wgt_slot_ptr
    mov ecx, [rel fb_width]
    sub ecx, 172
    mov [rax + WGI_X], ecx
    mov ecx, [rel fb_height]
    sub ecx, 44
    mov [rax + WGI_Y], ecx
    mov dword [rax + WGI_W], 164
    mov dword [rax + WGI_H], 28
    xor ecx, ecx
    cmp byte [rel lock_card_help], 0
    sete cl
    mov [rax + WGI_FLAGS], ecx
    movzx eax, byte [rel input_layout_id]
    cmp eax, 4
    jb .language_tag
    xor eax, eax
.language_tag:
    imul eax, 3
    lea rdx, [rel lock_layout_texts]
    mov cx, [rdx + rax]
    mov [rel lock_language_caption + 10], cx
    lea rsi, [rel lock_language_caption]
    call wgt_set_text
.out:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; EDI current widget, ESI direction 0 forward/1 reverse; EAX=1 handled.
; Expanded ring reaches every key, Space/Backspace/Shift/Close/Contrast/Larger and submit.
lock_osk_tab:
    cmp byte [rel lock_card_help], 0
    jne .no
    mov eax, edi
    sub eax, [rel lock_widget_first]
    test esi, esi
    jnz .peek_back
    cmp eax, 6
    je .peek_focus
    cmp eax, LOCK_PEEK
    je .submit_focus
    jmp .peek_done
.peek_back:
    cmp eax, 7
    je .peek_focus
    cmp eax, LOCK_PEEK
    je .field
.peek_done:
    cmp byte [rel lock_osk_open], 1
    je .expanded
    test esi, esi
    jnz .reverse
    cmp eax, LOCK_LANGUAGE
    je .field
    cmp eax, LOCK_OSK_ENTRY
    je .language_focus
    cmp eax, 9
    je .entry
    cmp eax, 7
    jne .no
    push rdi
    mov edi, [rel lock_widget_first]
    add edi, 9
    call wgt_slot_ptr
    test dword [rax + WGI_FLAGS], 1
    pop rdi
    jnz .no
.entry:
    mov eax, LOCK_OSK_ENTRY
    jmp .focus
.reverse:
    cmp eax, 6
    je .language_focus
    cmp eax, LOCK_LANGUAGE
    je .entry
    cmp eax, LOCK_OSK_ENTRY
    jne .no
    push rdi
    mov edi, [rel lock_widget_first]
    add edi, 9
    call wgt_slot_ptr
    test dword [rax + WGI_FLAGS], 1
    pop rdi
    mov eax, 9
    jnz .focus
    mov eax, 7
    jmp .focus
.expanded:
    test esi, esi
    jnz .expanded_back
    cmp eax, 6
    je .submit_focus
    cmp eax, 7
    je .first
    cmp eax, LOCK_OSK_FIRST
    jb .field
    cmp eax, LOCK_LANGUAGE
    jae .field
    inc eax
    jmp .focus
.expanded_back:
    cmp eax, 6
    je .last
    cmp eax, 7
    je .field
    cmp eax, LOCK_OSK_FIRST
    je .submit_focus
    cmp eax, LOCK_OSK_FIRST
    jb .field
    cmp eax, LOCK_LANGUAGE
    ja .field
    dec eax
    jmp .focus
.last:
.language_focus:
    mov eax, LOCK_LANGUAGE
    jmp .focus
.peek_focus:
    mov eax, LOCK_PEEK
    jmp .focus
.submit_focus:
    mov eax, 7
    jmp .focus
.first:
    mov eax, LOCK_OSK_FIRST
    jmp .focus
.field:
    mov eax, 6
.focus:
    add eax, [rel lock_widget_first]
    mov [rel wgt_focus_id], eax
    mov [rel wgt_focus_by_win + LOCK_SLOT*4], eax
    mov eax, 1
    ret
.no:
    xor eax, eax
    ret

; Explicitly labelled Settings action, after its unchanged local owner/epoch
; check. Ordinary lock clears the old input and authority before keys appear.
lock_osk_from_settings:
    call session_shell_lock
    call lock_screen_sync
    cmp byte [rel session_locked], SESSION_LOCKED
    jne .out
    cmp byte [rel lock_composition_ok], 1
    jne .out
    mov byte [rel lock_osk_open], 1
    jmp lock_screen_paint
.out:
    ret

; Six captions fit with 9px cells, six-pixel gaps and 20px margins.
lock_osk_action_rects: dd 20,61, 87,97, 190,61, 257,61, 324,133, 463,115
lock_osk_contrast_off: db "High contrast",0
lock_osk_contrast_on: db "Contrast: on",0
lock_osk_larger_off: db "Larger text",0
lock_osk_larger_on: db "Text: large",0

lock_osk_lower: db 96,"1234567890-=qwertyuiop[]",92,"asdfghjkl;",39,"zxcvbnm,./"
lock_osk_upper: db "~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:",34,"ZXCVBNM<>?"
%macro WDATA_gui_lock_keyboard 0
lock_osk_open: db 0
lock_osk_shift: db 0
lock_osk_label: db 0,0
lock_language_caption: db "Keyboard: US",0
%endmacro
WDATA_DEFER WDATA_gui_lock_keyboard
