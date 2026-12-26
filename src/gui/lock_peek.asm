;; MODULE gui/lock_peek
;; LAYER 6
;; PURPOSE Deliberate native Peek/Hide, without a plaintext capture surface.
;; EXPORTS lock_peek_activate, lock_peek_layout, lock_peek_end, lock_peek_overlay
;; IMPORTS gui/lock_screen, gui/widget, gui/window, gui/chat_app, sec/session
;; OWNER saga:login_surfaces
;
; The public field, hooks and SCREEN/SCREEN2's fb_base are ALWAYS masked.
; Only the completed presenter writes glyphs to its distinct physical scanout.
; A new editor revision, focus/session/surface change, DPMS or explicit Hide
; retires the reveal. No secret copy, preference, command or authority change.

lock_peek_activate:
    mov eax, edi
    sub eax, [rel lock_widget_first]
    cmp eax, LOCK_PEEK
    jne .no
    cmp byte [rel session_locked], SESSION_LOCKED
    jne .handled
    cmp dword [rel wm_focus], LOCK_SLOT
    jne .handled
    cmp byte [rel lock_card_help], 0
    jne .handled
    test esi, esi
    jnz .key
    cmp byte [rel wm_pointer_origin], WM_PTR_ORIGIN_HUMAN
    jne .handled
    jmp .human
.key:
    cmp byte [rel input_key_origin], KO_HUMAN
    jne .handled
.human:
    cmp byte [rel lock_peek_active], 0
    je .begin
    call lock_peek_end
    jmp .handled
.begin:
    ; The ordinary button owns focus. A foreign/hidden widget cannot activate.
    mov [rel wgt_focus_id], edi
    mov [rel wgt_focus_by_win + LOCK_SLOT*4], edi
    call lock_peek_observe
    test eax, eax
    jz .handled
    push rsi
    push rdi
    push rcx
    lea rsi, [rel lock_peek_current]
    lea rdi, [rel lock_peek_binding]
    mov ecx, 10
    cld
    rep movsq
    pop rcx
    pop rdi
    pop rsi
    mov byte [rel lock_peek_active], 1
    mov byte [rel lock_submit_pending], 0
    mov byte [rel lock_submit_human], 0
    call lock_screen_paint
    call fb_present_all
.handled:
    mov eax, 1
    ret
.no:
    xor eax, eax
    ret

; EAX=1 and RDI=field row only for the actual current native lock surface.
; The ten non-secret presentation fields bind a reveal to exactly that estate.
lock_peek_observe:
    cmp byte [rel session_locked], SESSION_LOCKED
    jne .no
    cmp dword [rel wm_focus], LOCK_SLOT
    jne .no
    cmp byte [rel lock_composition_ok], 1
    jne .no
    cmp byte [rel lock_card_help], 0
    jne .no
    cmp byte [rel dpms_blanked], 0
    jne .no
    cmp word [rel lock_fade_alpha], 256
    jne .no
    mov eax, [rel lock_widget_first]
    add eax, LOCK_PEEK
    jc .no
    cmp eax, [rel wgt_count]
    jae .no
    cmp eax, [rel wgt_focus_id]
    jne .no
    cmp eax, [rel wgt_focus_by_win + LOCK_SLOT*4]
    jne .no
    mov edi, eax
    call wgt_slot_ptr
    test dword [rax + WGI_FLAGS], 1
    jz .no
    cmp dword [rax + WGI_WIN], LOCK_SLOT
    jne .no
    mov edi, [rel lock_widget_first]
    add edi, 6
    cmp edi, [rel wgt_secret_owner]
    jne .no
    call wgt_secret_human
    test eax, eax
    jz .no
    call wgt_slot_ptr
    mov rdi, rax
    test dword [rdi + WGI_FLAGS], 1
    jz .no
    cmp dword [rdi + WGI_WIN], LOCK_SLOT
    jne .no
    mov eax, [rel wgt_secret_type]
    inc eax
    cmp eax, [rdi + WGI_TYPE]
    jne .no
    ; The generic secret painter uses x+6,y+6 and reserves the inset submit.
    mov eax, [rdi + WGI_X]
    test eax, eax
    js .no
    mov ecx, [rdi + WGI_W]
    cmp ecx, 60
    jl .no
    add rax, rcx
    mov edx, [rel fb_width]
    test edx, edx
    jle .no
    cmp rax, rdx
    ja .no
    mov eax, [rdi + WGI_Y]
    test eax, eax
    js .no
    mov ecx, [rdi + WGI_H]
    cmp ecx, 28
    jl .no
    add rax, rcx
    mov edx, [rel fb_height]
    test edx, edx
    jle .no
    cmp rax, rdx
    ja .no
    ; A direct, aliased, overlapping or wrapped surface cannot hide captures.
    mov r8, [rel fb_shadow_base]
    test r8, r8
    jz .no
    cmp r8, [rel fb_base]
    jne .no
    mov r9, [rel fb_scanout_base]
    test r9, r9
    jz .no
    mov eax, [rel fb_stride]
    cmp eax, [rel fb_width]
    jb .no
    mov edx, [rel fb_height]
    imul rax, rdx
    mov rdx, rax
    shr rdx, 62
    jnz .no
    shl rax, 2
    add rax, r8                       ; shadow end
    jc .no
    mov r10, rax
    mov eax, [rel fb_stride]
    cmp byte [rel fb_scale], 1
    je .pitch
    cmp byte [rel fb_scale], 2
    jne .no
    mov eax, [rel fb_out_stride]
    mov edx, [rel fb_width]
    shl rdx, 1
    cmp rax, rdx
    jb .no
.pitch:
    mov edx, [rel fb_height]
    imul rax, rdx
    movzx edx, byte [rel fb_scale]
    mul rdx
    test rdx, rdx
    jnz .no
    mov rdx, rax
    shr rdx, 62
    jnz .no
    shl rax, 2
    add rax, r9                       ; scanout end
    jc .no
    cmp r8, rax
    jae .disjoint
    cmp r9, r10
    jb .no
.disjoint:
    mov rax, [rel wgt_secret_revision]
    cmp rax, -1                       ; no presentation lifetime across saturation
    je .no
    mov [rel lock_peek_current], rax
    mov rax, [rel session_authority_epoch]
    mov [rel lock_peek_current + 8], rax
    mov eax, [rel wgt_secret_owner]
    mov [rel lock_peek_current + 16], rax
    mov [rel lock_peek_current + 24], r8
    mov [rel lock_peek_current + 32], r9
    mov eax, [rel fb_width]
    mov edx, [rel fb_height]
    shl rdx, 32
    or rax, rdx
    mov [rel lock_peek_current + 40], rax
    mov eax, [rel fb_stride]
    mov edx, [rel fb_out_stride]
    shl rdx, 32
    or rax, rdx
    mov [rel lock_peek_current + 48], rax
    movzx eax, byte [rel fb_scale]
    mov [rel lock_peek_current + 56], rax
    mov rax, [rdi + WGI_X]             ; contiguous x,y and w,h dwords
    mov [rel lock_peek_current + 64], rax
    mov rax, [rdi + WGI_W]
    mov [rel lock_peek_current + 72], rax
    mov eax, 1
    ret
.no:
    xor eax, eax
    ret

; Called after the ordinary card/OSK layout, not from the authority path.
lock_peek_layout:
    push rbx
    push r12
    mov edi, [rel lock_widget_first]
    add edi, 6
    call wgt_slot_ptr
    mov r12, rax
    mov edi, [rel lock_widget_first]
    add edi, LOCK_PEEK
    call wgt_slot_ptr
    mov ebx, [r12 + WGI_X]
    add ebx, [r12 + WGI_W]
    sub ebx, 136
    mov [rax + WGI_X], ebx
    mov ebx, [r12 + WGI_Y]
    sub ebx, 30
    mov [rax + WGI_Y], ebx
    mov dword [rax + WGI_W], 80
    mov dword [rax + WGI_H], 26
    xor ebx, ebx
    cmp byte [rel lock_card_help], 0
    sete bl
    mov [rax + WGI_FLAGS], ebx
    lea rsi, [rel lock_peek_caption]
    cmp byte [rel lock_peek_active], 0
    je .caption
    lea rsi, [rel lock_peek_hide_caption]
.caption:
    call wgt_set_text
    mov edi, [rel lock_widget_first]
    add edi, 3
    call wgt_slot_ptr
    mov ebx, [r12 + WGI_W]
    sub ebx, 144
    mov [rax + WGI_W], ebx
    pop r12
    pop rbx
    ret

; Retire first, then repaint from the masked public state. Preserve every
; register: the secret editor calls this while it still owns its arguments.
lock_peek_end:
    cmp byte [rel lock_peek_active], 0
    je .done
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov byte [rel lock_peek_active], 0
    ; A live whole-frame present is only queued and copied later in idle slices.
    ; Cover the exact row this reveal was drawn on NOW, from the masked shadow,
    ; through the ordinary presenter and all its gates. An explicit rectangle is
    ; synchronous unless raster damage is being batched, so suspend only that.
    movzx ebx, byte [rel fb_present_damage_active]
    mov byte [rel fb_present_damage_active], 0
    mov r8d, [rel lock_peek_binding + 64]
    add r8d, 6
    mov r9d, [rel lock_peek_binding + 68]
    add r9d, 6
    mov r10d, [rel lock_peek_binding + 72]
    sub r10d, 52
    and r10d, -8                       ; the same glyph lane the overlay paints
    mov r11d, 16
    call fb_present_rect
    mov [rel fb_present_damage_active], bl
    mov edi, [rel lock_widget_first]
    add edi, LOCK_PEEK
    lea rsi, [rel lock_peek_caption]
    call wgt_set_text
    call wgt_draw_id
    call fb_present_all
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
.done:
    ret

; Presenter callback after copying the masked shadow and before the cursor.
; A partial present restores the complete private glyph row, so its dirty
; rectangle can neither erase a live reveal nor retain one after invalidation.
lock_peek_overlay:
    cmp byte [rel lock_peek_active], 0
    je .done
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    call lock_peek_observe
    test eax, eax
    jz .retire
    mov r12, rdi
    lea rsi, [rel lock_peek_current]
    lea rdi, [rel lock_peek_binding]
    mov ecx, 10
    cld
    repe cmpsq
    jne .retire
    mov r13d, [r12 + WGI_W]
    sub r13d, 52
    shr r13d, 3                       ; exactly the ordinary field's glyph lane
    mov r14d, [rel wgt_secret_len]
    lea r15, [rel wgt_secret_bytes]
    cmp r14d, r13d
    jbe .fits
    add r15, r14
    sub r15, r13
    mov r14d, r13d                    ; show the current tail, never other bytes
.fits:
    mov r8d, [r12 + WGI_X]
    add r8d, 6
    mov r9d, [r12 + WGI_Y]
    add r9d, 6
.glyph:
    mov edx, 32
    test r14d, r14d
    jz .blank
    movzx edx, byte [r15]
    inc r15
    dec r14d
.blank:
    mov ebx, WGT_TF_FG
    mov ecx, WGT_TF_BG
    call lock_peek_glyph
    add r8d, 8
    dec r13d
    jnz .glyph
    jmp .out
.retire:
    call lock_peek_end
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
.done:
    ret

; The caller just validated bounds, pitches, scale and disjoint surfaces.
; Use the ordinary font's SAME pixel engine, with no global fb_base redirect,
; hook, damage notification, screenshot copy or plaintext string allocation.
lock_peek_glyph:
    push rax
    push rsi
    push rdi
    push r10
    push r11
    movzx eax, dl
    shl eax, 4
    lea rsi, [rel font_8x16]
    add rsi, rax
    movzx r11d, byte [rel fb_scale]
    mov r10d, [rel fb_stride]
    cmp r11d, 2
    jne .pitch
    mov r10d, [rel fb_out_stride]
.pitch:
    shl r10, 2
    mov eax, r9d
    imul rax, r11
    imul rax, r10
    mov edi, r8d
    imul rdi, r11
    lea rax, [rax + rdi*4]
    mov rdi, [rel fb_scanout_base]
    add rdi, rax
    call fb_glyph8x16_pixels
    pop r11
    pop r10
    pop rdi
    pop rsi
    pop rax
    ret

align 8
lock_peek_binding: times 10 dq 0
lock_peek_current: times 10 dq 0
lock_peek_active: db 0
lock_peek_caption: db "Peek",0
lock_peek_hide_caption: db "Hide",0
