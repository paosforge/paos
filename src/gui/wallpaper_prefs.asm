;; MODULE gui/wallpaper_prefs
;; LAYER 6
;; EXPORTS wallpaper_prefs_declare, wallpaper_prefs_reply_retire, wallpaper_prefs_scan, wallpaper_prefs_click, wallpaper_prefs_key, wallpaper_prefs_tick, wallpaper_stock_import, wallpaper_stock_choice, wp_ids, wp_live
;; IMPORTS svc/command_hook, gui/command_gui, dev/ps2, gui/start_programs, gui/form_loader, gui/widget, gui/window, gui/widget_image, gui/img/img_core, gui/img/img_source, gui/img/img_cache, gui/config_prefs, sec/session, sec/principal, svc/command, svc/command_auth, boot/boot_esp_guid, fs/vfs
;; CAPS CAP_GUI
;; OWNER rc-codex-av
;; CONTEXT: bsp_only
; Nine original-size JPEGs use the GUID-bound read-only boot ESP. Choice10
; uses the fixed immutable embedded BMP; no user path enters PAOS.CFG.
; Human native buttons capture local OWNER epoch and exact form/widget identity.
; Their work happens on the BSP tick; the same authority is rechecked after IO
; and decoding, before publication. Failed loads keep the old pinned image.
; A validated PAOS.CFG imports only an ordinal; its first unlocked OWNER tick
; restores it once. Missing files never create a repeated per-frame IO loop.

WP_COUNT equ 12                         ; status, Default, nine JPEGs, fixed BMP

wallpaper_stock_import:                 ; boot-only, already validated record
    cmp edi, 10
    ja .out
    mov [rel wallpaper_stock_choice], dil
    mov byte [rel wp_restore], 1
.out:
    ret

wallpaper_prefs_scan:
    push rbx
    mov byte [rel wp_live], 0
    mov edi, FORM_WALLPAPERS_INDEX
    mov esi, WP_COUNT
    lea rdx, [rel wp_ids]
    call sp_form_widgets_n
    cmp eax, WP_COUNT
    jne .out
    mov [rel wp_slot], ecx
    xor ebx, ebx
.types:
    lea rdx, [rel wp_ids]
    mov edi, [rdx+rbx*4]
    call wgt_slot_ptr
    mov edx, WGT_TYPE_BUTTON
    test ebx, ebx
    jnz .type
    mov edx, WGT_TYPE_LABEL
.type:
    cmp [rax+WGI_TYPE], edx
    jne .out
    test dword [rax+WGI_FLAGS], 1
    jz .out
    inc ebx
    cmp ebx, WP_COUNT
    jb .types
    mov ecx, [rel wp_slot]
    mov byte [rel wp_live], 1
    ; Establish keyboard focus when a fresh form has none. Leave a user's
    ; existing focused button alone; all eleven are ordinary kit buttons.
    lea rdx, [rel wgt_focus_by_win]
    cmp dword [rdx+rcx*4], -1
    jne .out
    mov eax, [rel wp_ids+4]
    mov [rdx+rcx*4], eax
    cmp ecx, [rel wm_focus]
    jne .out
    mov [rel wgt_focus_id], eax
.out:
    pop rbx
    ret

; EDI hit widget. Returns1 only for this form's eleven choice buttons.
wallpaper_prefs_click:
    push rbx
    mov ebx, edi
    call wallpaper_prefs_scan
    mov edi, ebx
    call wp_button
    test eax, eax
    js .no
    mov ebx, eax
    cmp byte [rel wm_pointer_origin], WM_PTR_ORIGIN_HUMAN
    jne .taken
    mov esi, ebx
    add esi, SP_ARM_WALL
    call sp_arm_holds
    test eax, eax
    jz .taken
    call wp_capture
.taken:
    mov eax, 1
    pop rbx
    ret
.no:
    xor eax, eax
    pop rbx
    ret

; EDI focused widget, EAX key. The kit owns Tab; injected activation is inert.
wallpaper_prefs_key:
    push rbx
    push r12
    mov ebx, edi
    mov r12d, eax
    call wallpaper_prefs_scan
    mov edi, ebx
    call wp_button
    test eax, eax
    js .no
    mov ebx, eax
    cmp r12d, GUI_KEY_ENTER
    je .activate
    cmp r12d, ' '
    jne .no
.activate:
    cmp byte [rel input_key_origin], KO_HUMAN
    jne .taken
    call wp_capture
.taken:
    mov eax, 1
    jmp .out
.no:
    xor eax, eax
.out:
    pop r12
    pop rbx
    ret

wp_button:                             ; EDI id -> EAX ordinal0..10 / -1
    cmp byte [rel wp_live], 1
    jne .no
    xor ecx, ecx
    lea rdx, [rel wp_ids+4]
.loop:
    cmp edi, [rdx+rcx*4]
    je .found
    inc ecx
    cmp ecx, 11
    jb .loop
.no:
    mov eax, -1
    ret
.found:
    mov eax, ecx
    ret

wp_capture:                            ; EBX validated ordinal, local event
    mov byte [rel wp_pending], 0
    cmp byte [rel cmd_in_dispatch], 0
    jne .out
    cmp byte [rel command_auth_remote_active], 0
    jne .out
    call session_shell_local_authority
    cmp rax, PRIN_OWNER
    jne .out
    test rdx, rdx
    jz .out
    mov [rel wp_pid], rax
    mov [rel wp_epoch], rdx
    mov ecx, [rel wp_slot]
    cmp ecx, [rel wm_focus]
    jne .out
    mov [rel wp_pending_slot], ecx
    mov [rel wp_pick], bl
    lea rax, [rel wp_ids+4]
    mov eax, [rax+rbx*4]
    mov [rel wp_pending_widget], eax
    mov byte [rel wp_pending], 1
.out:
    ret

; Preserve callee saved registers for both actual deferred UI and restore.
wallpaper_prefs_tick:
    cmp byte [rel cmd_in_dispatch], 0
    jne .out
    cmp byte [rel command_auth_remote_active], 0
    jne .out
    push rbx
    push r12
    push r13
    push r14
    push r15
    call wallpaper_prefs_scan
    cmp byte [rel wp_pending], 1
    je .human
    cmp byte [rel wp_restore], 1
    jne .done
    call session_shell_local_authority
    cmp rax, PRIN_OWNER
    jne .done
    test rdx, rdx
    jz .done
    mov r12, rax
    mov r13, rdx
    movzx r14d, byte [rel wallpaper_stock_choice]
    mov dword [rel wp_pending_slot], -1
    mov byte [rel wp_restore], 0         ; once, only after a real unlocked login
    jmp .apply
.human:
    mov byte [rel wp_pending], 0
    mov byte [rel wp_restore], 0
    mov r12, [rel wp_pid]
    mov r13, [rel wp_epoch]
    movzx r14d, byte [rel wp_pick]
.apply:
    call wp_owner_current
    test eax, eax
    jnz .refused
    call wp_load
    test eax, eax
    jnz .refused
    ; Save only a human change. Restoring a signed preference never rewrites it.
    cmp dword [rel wp_pending_slot], -1
    je .done
    mov rdi, r12
    mov rsi, r13
    call config_prefs_save
    lea rsi, [rel wp_s_saved]
    test eax, eax
    jz .say
    lea rsi, [rel wp_s_runtime]
    jmp .say
.refused:
    lea rsi, [rel wp_s_refused]
.say:
    cmp byte [rel wp_live], 1
    jne .done
    mov edi, [rel wp_ids]
    call wgt_set_text
    call wmx_draw_all
.done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
.out:
    ret

; Captured local session, plus unchanged focused form/button for human actions.
wp_owner_current:
    cmp byte [rel cmd_in_dispatch], 0
    jne .bad
    cmp byte [rel command_auth_remote_active], 0
    jne .bad
    cmp r12, PRIN_OWNER
    jne .bad
    test r13, r13
    jz .bad
    call session_shell_local_authority
    cmp rax, r12
    jne .bad
    cmp rdx, r13
    jne .bad
    cmp dword [rel wp_pending_slot], -1
    je .ok
    call wallpaper_prefs_scan
    cmp byte [rel wp_live], 1
    jne .bad
    mov eax, [rel wp_slot]
    cmp eax, [rel wp_pending_slot]
    jne .bad
    cmp eax, [rel wm_focus]
    jne .bad
    lea rdx, [rel wm_state]
    cmp dword [rdx+rax*4], WM_VISIBLE
    jne .bad
    lea rax, [rel wp_ids+4]
    mov eax, [rax+r14*4]
    cmp eax, [rel wp_pending_widget]
    jne .bad
.ok:
    xor eax, eax
    ret
.bad:
    mov eax, -1
    ret

; r14d ordinal. Uses the existing source/cache contracts, never paint IO.
wp_load:
    xor r15d, r15d
    cmp r14d, 10
    ja .bad
    cmp dword [rel fb_width], 0
    je .bad
    cmp dword [rel fb_height], 0
    je .bad
    mov eax, [rel fb_width]
    mov [rel wp_target_w], eax
    mov eax, [rel fb_height]
    mov [rel wp_target_h], eax
    test r14d, r14d
    jz .default
    cmp r14d, 10
    je .embedded
    cmp byte [rel boot_esp_part_guid_ok], 1
    jne .bad
    lea rdi, [rel boot_esp_part_guid]
    call vfs_open_boot_esp
    cmp rax, -1
    je .bad
    mov edi, eax
    mov eax, r14d
    dec eax
    imul eax, WP_PATH_SIZE
    lea rsi, [rel wp_paths]
    add rsi, rax
    mov edx, WP_PATH_LEN
    call img_source_acquire
    test rax, rax
    jz .bad
    mov r15, rax
.bind:
    mov rdi, rax
    mov esi, [rel fb_width]
    mov edx, [rel fb_height]
    call img_cache_bind
    test eax, eax
    jnz .retire
    mov ebx, ecx
    push rdx
    call wp_owner_current
    pop rdx
    test eax, eax
    jnz .retire
    cmp r14d, 10
    je .embedded_current
    push rdx
    mov rdi, r15
    call img_source_current
    pop rdx
    test eax, eax
    jnz .retire
.dimensions:
    mov eax, [rel fb_width]
    cmp eax, [rel wp_target_w]
    jne .retire
    mov eax, [rel fb_height]
    cmp eax, [rel wp_target_h]
    jne .retire
    mov [rel wallpaper_state+WIS_NW], ebx
    mov [rel wallpaper_state+WIS_NH], edx
    mov eax, [rel fb_width]
    mov [rel wallpaper_state+WIS_OUTW], eax
    mov [rel img_cache_pin_w], eax
    mov eax, [rel fb_height]
    mov [rel wallpaper_state+WIS_OUTH], eax
    mov [rel img_cache_pin_h], eax
    jmp .publish
.embedded:
    lea rdi, [rel wp_bmp]
    call img_asset_find
    test rax, rax
    jz .bad
    mov r15, rax
    jmp .bind
.embedded_current:
    ; Embedded rows/bytes are immutable. Re-resolve the one supported name;
    ; never interpret an embedded row as an owned VFS source descriptor.
    push rdx
    lea rdi, [rel wp_bmp]
    call img_asset_find
    pop rdx
    cmp rax, r15
    jne .retire
    jmp .dimensions
.default:
    call wp_owner_current
    test eax, eax
    jnz .bad
.publish:
    mov dword [rel wallpaper_state+WIS_FIT], WIMG_FIT_SCALE ; picker/default replaces tile
    mov rdi, [rel wallpaper_state+WIS_SRC]
    mov [rel wallpaper_state+WIS_SRC], r15
    mov [rel img_cache_pin_asset], r15
    mov [rel wallpaper_stock_choice], r14b
    call img_source_retire
    call ps2_cursor_hide
    CADENCE_BATCH_BEGIN
    xor r8d, r8d
    xor r9d, r9d
    mov r10d, [rel fb_width]
    mov r11d, [rel fb_height]
    call wallpaper_paint_rect
    call wmx_draw_all
    CADENCE_BATCH_END
    call ps2_cursor_show
    xor eax, eax
    ret
.retire:
    mov rdi, r15
    call img_source_retire
.bad:
    mov eax, -1
    ret

; WALLPAPERPREFS_COMMAND_BEGIN
; Public cached wallpaper state only. No selection, IO, login or pending authority.
wallpaper_prefs_declare:
    lea  rdi, [rel str_verb_wallpaperprefs]
    lea  rsi, [rel cmd_verb_wallpaperprefs]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    xor  r9, r9
    call command_register_verb
    ret

cmd_verb_wallpaperprefs:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rdi
    mov  r12, rsi
    call wallpaper_prefs_reply_retire
    mov  rax, [rbx + REQ_ARG]
    test rax, rax
    jz   .report
    cmp  byte [rax], 0
    jne  .bad
.report:
    call wallpaper_prefs_reply
    mov  qword [r12 + RSP_CODE], CMDE_OK
    mov  qword [r12 + RSP_VAL], 0
    jmp  .out
.bad:
    mov  qword [r12 + RSP_CODE], CMDE_BADARG
.out:
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

wallpaper_prefs_reply_retire:
    mov  byte [rel gui_out_ready], 0
    mov  byte [rel gui_out_buf], 0
    jmp  gui_out_reset

; Read only a current native form, including a minimized window. Never
; call wallpaper_prefs_scan: it can establish focus. Validate form, title,
; widget bounds/type/window/visibility/id before reporting its pending choice.
wallpaper_prefs_read_live:
    push rbx
    push r12
    push r13
    cmp byte [rel wp_live], 1
    jne .bad
    mov r12d, [rel wp_slot]
    cmp r12d, WM_MAX
    jae .bad
    lea rax, [rel wm_state]
    cmp dword [rax+r12*4], WM_VISIBLE
    je .form
    cmp dword [rax+r12*4], WM_MIN
    jne .bad
.form:
    cmp [rel form_active_slot+FORM_WALLPAPERS_INDEX*4], r12d
    jne .bad
    lea rax, [rel form_titles+FORM_WALLPAPERS_INDEX*FORM_TITLE_MAX]
    lea rdx, [rel wm_title]
    cmp [rdx+r12*8], rax
    jne .bad
    xor ebx, ebx
.widget:
    lea rax, [rel wp_ids]
    mov edi, [rax+rbx*4]
    cmp edi, WGT_MAX
    jae .bad
    cmp edi, [rel wgt_count]
    jae .bad
    call wgt_slot_ptr
    cmp [rax+WGI_WIN], r12d
    jne .bad
    test dword [rax+WGI_FLAGS], 1
    jz .bad
    mov edx, WGT_TYPE_BUTTON
    test ebx, ebx
    jnz .type
    mov edx, WGT_TYPE_LABEL
.type:
    cmp [rax+WGI_TYPE], edx
    jne .bad
    mov rdx, [rax+WGI_ID]
    test rdx, rdx
    jz .bad
    lea r13, [rel str_wpr_ids]
    lea r13, [r13+rbx*8]
    xor ecx, ecx
.name:
    mov al, [r13+rcx]
    cmp al, [rdx+rcx]
    jne .bad
    test al, al
    jz .next
    inc ecx
    cmp ecx, 8
    jb .name
    jmp .bad
.next:
    inc ebx
    cmp ebx, WP_COUNT
    jb .widget
    mov eax, 1
    jmp .out
.bad:
    xor eax, eax
.out:
    pop r13
    pop r12
    pop rbx
    ret

; EDI already validated live flag -> EAX cached pending ordinal or UINT32_MAX.
; This is an observation, never admission to act on the retained local choice.
wallpaper_prefs_read_pending:
    test edi, edi
    jz .none
    cmp byte [rel wp_pending], 1
    jne .none
    movzx eax, byte [rel wp_pick]
    cmp eax, 10
    ja .none
    mov edx, [rel wp_pending_slot]
    cmp edx, [rel wp_slot]
    jne .none
    lea rdx, [rel wp_ids+4]
    mov edx, [rdx+rax*4]
    cmp edx, [rel wp_pending_widget]
    jne .none
    ret
.none:
    mov eax, -1
    ret

wallpaper_prefs_reply:
    push rbx
    push r12
    sub rsp, 8
    call wallpaper_prefs_read_live
    mov r12d, eax
    mov edi, eax
    call wallpaper_prefs_read_pending
    mov ebx, eax
    lea rdi, [rel str_wpr_live]
    call gui_out_str
    mov edi, r12d
    call gui_out_dec
    lea rdi, [rel str_wpr_choice]
    call gui_out_str
    movzx edi, byte [rel wallpaper_stock_choice]
    cmp edi, 10
    jbe .choice
    mov edi, -1
.choice:
    call gui_out_dec
    lea rdi, [rel str_wpr_pending]
    call gui_out_str
    xor edi, edi
    cmp ebx, -1
    je .pending
    mov edi, 1
.pending:
    call gui_out_dec
    lea rdi, [rel str_wpr_pending_choice]
    call gui_out_str
    mov edi, ebx
    call gui_out_dec
    lea rdi, [rel str_wpr_restore]
    call gui_out_str
    movzx edi, byte [rel wp_restore]
    cmp edi, 1
    jbe .restore
    mov edi, -1
.restore:
    call gui_out_dec
    mov byte [rel gui_out_ready], 1
    add rsp, 8
    pop r12
    pop rbx
    ret

str_verb_wallpaperprefs: db "WALLPAPERPREFS", 0
str_wpr_live: db " WALLPAPERPREFS live=", 0
str_wpr_choice: db " stock_choice=", 0
str_wpr_pending: db " pending=", 0
str_wpr_pending_choice: db " pending_choice=", 0
str_wpr_restore: db " restore_pending=", 0
str_wpr_ids:
    db "state",0,0,0
    db "pick0",0,0,0
    db "pick1",0,0,0
    db "pick2",0,0,0
    db "pick3",0,0,0
    db "pick4",0,0,0
    db "pick5",0,0,0
    db "pick6",0,0,0
    db "pick7",0,0,0
    db "pick8",0,0,0
    db "pick9",0,0,0
    db "pick10",0,0
; WALLPAPERPREFS_COMMAND_END

wp_s_saved: db 'Saved',0
wp_s_runtime: db 'Applied until restart; save failed',0
wp_s_refused: db 'Unavailable; wallpaper kept',0
wp_bmp: db 'kat_quad16.bmp',0
wp_paths:
%assign wp_i 1
%rep 9
    db '/EFI/PaOS/wall/W0', '0'+wp_i, '.JPG',0
%assign wp_i wp_i+1
%endrep
WP_PATH_LEN equ 22
WP_PATH_SIZE equ WP_PATH_LEN+1

%include "core/abi/wdata.inc"
%macro WDATA_gui_wallpaper_prefs 0
align 8, db 0
wp_pid: dq 0
wp_epoch: dq 0
align 64, db 0
wp_ids: times WP_COUNT dd -1
wp_slot: dd -1
wp_pending_slot: dd -1
wp_pending_widget: dd -1
wp_target_w: dd 0
wp_target_h: dd 0
wp_live: db 0
wp_pending: db 0
wp_pick: db 0
wp_restore: db 0
wallpaper_stock_choice: db 0
%endmacro
WDATA_DEFER WDATA_gui_wallpaper_prefs
